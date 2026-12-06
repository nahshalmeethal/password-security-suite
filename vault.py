#!/usr/bin/env python3
"""
Local Encrypted Password Vault
==============================

Stores site credentials in a single encrypted file (default: vault.enc)
next to this script. Encryption is AES-256-GCM from the `cryptography`
library; the key is derived from the master password with
PBKDF2-HMAC-SHA256 (600,000 iterations, per OWASP guidance) and a random
32-byte salt. The master password is NEVER stored -- it is asked for
with getpass on every run, and a wrong master password fails
decryption (AES-GCM authentication tag check).

File format (JSON envelope, all binary fields base64):
    {
      "format": "password-security-suite-vault",
      "version": 1,
      "kdf": "PBKDF2-HMAC-SHA256",
      "iterations": 600000,
      "salt": "<base64>",
      "nonce": "<base64>",          # 12-byte GCM nonce, fresh per save
      "ciphertext": "<base64>"      # AES-256-GCM ciphertext (+ 16-byte tag)
    }
The plaintext is JSON: {"entries": [{"site", "username", "password",
"notes", "created_utc", "updated_utc"}, ...]}.

Security notes:
  * The vault file is created with mode 0600 (owner read/write only).
  * `list` shows site + username only -- never passwords.
  * `get` prints the password for one entry only, after the master
    password has been entered. Nothing is written to any log.
  * If `cryptography` is not installed, the vault refuses to run.
    There is NO stdlib fallback: implementing AES by hand would be
    inventing crypto, which this project will not do.
    Install it with:  pip install cryptography
  * For automated tests only, the master password may be supplied via
    the PSS_VAULT_MASTER environment variable. Do NOT use that in real
    use -- it leaks the master password to the process environment.

Usage:
    python3 vault.py init
    python3 vault.py add --site example.com --username alice
    python3 vault.py add --site example.com --username alice --password 'x'
    python3 vault.py get --site example.com
    python3 vault.py list
    python3 vault.py delete --site example.com
    python3 vault.py change-master
    python3 vault.py --vault /path/to/vault.enc <command> ...
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import string
import sys
from datetime import datetime, timezone
from pathlib import Path

# The vault needs real AES. `cryptography` is the only acceptable
# source here -- no hand-rolled fallback.
try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:  # pragma: no cover
    print(
        "Error: the 'cryptography' library is required for the vault.\n"
        "Install it with:  pip install cryptography\n"
        "There is no stdlib fallback -- this project will not invent crypto.",
        file=sys.stderr,
    )
    raise SystemExit(2)

# Reuse the checker's strength scoring + password generator when available.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from password_checker import generate_password, score_password, load_common_passwords
except ImportError:  # pragma: no cover - checker lives next to vault.py
    generate_password = None  # type: ignore
    score_password = None  # type: ignore
    load_common_passwords = None  # type: ignore

VAULT_FORMAT = "password-security-suite-vault"
VAULT_VERSION = 1
KDF_ITERATIONS = 600_000  # OWASP recommendation for PBKDF2-HMAC-SHA256
SALT_BYTES = 32
NONCE_BYTES = 12  # GCM standard nonce size
KEY_BYTES = 32  # AES-256
MIN_MASTER_LENGTH = 8
DEFAULT_VAULT = Path(__file__).with_name("vault.enc")
# Test-only escape hatch (see module docstring). Never set this in real use.
MASTER_ENV_VAR = "PSS_VAULT_MASTER"


class VaultError(Exception):
    """User-facing vault error (bad password, missing file, ...)."""


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def _derive_key(master_password: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256 -> 32-byte AES-256 key."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(master_password.encode("utf-8"))


def _encrypt(master_password: str, plaintext: bytes) -> dict:
    """Encrypt with a fresh salt + nonce; return the JSON envelope."""
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    key = _derive_key(master_password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return {
        "format": VAULT_FORMAT,
        "version": VAULT_VERSION,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": KDF_ITERATIONS,
        "salt": _b64encode(salt),
        "nonce": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
    }


def _decrypt(master_password: str, envelope: dict) -> bytes:
    """Decrypt an envelope. Raises VaultError on wrong password/corruption."""
    try:
        salt = _b64decode(envelope["salt"])
        nonce = _b64decode(envelope["nonce"])
        ciphertext = _b64decode(envelope["ciphertext"])
    except (KeyError, ValueError, base64.binascii.Error) as exc:
        raise VaultError(f"Vault file is corrupted or not a vault: {exc}")
    key = _derive_key(master_password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise VaultError(
            "Wrong master password, or the vault file is corrupted."
        )


def _get_master_password(prompt: str = "Master password: ") -> str:
    """Ask for the master password (hidden input).

    PSS_VAULT_MASTER is honoured ONLY for automated tests.
    """
    env_master = os.environ.get(MASTER_ENV_VAR)
    if env_master:
        return env_master
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        raise VaultError("Cancelled.")


def _load_envelope(vault_path: Path) -> dict:
    if not vault_path.is_file():
        raise VaultError(
            f"No vault found at {vault_path}. Run `vault.py init` first."
        )
    try:
        envelope = json.loads(vault_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise VaultError(f"Could not read vault file {vault_path}: {exc}")
    if envelope.get("format") != VAULT_FORMAT:
        raise VaultError(f"{vault_path} is not a {VAULT_FORMAT} vault file.")
    return envelope


def _save_envelope(vault_path: Path, envelope: dict) -> None:
    """Write the envelope atomically-ish, with owner-only permissions."""
    tmp_path = vault_path.with_suffix(".enc.tmp")
    tmp_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, vault_path)
    os.chmod(vault_path, 0o600)


def _load_entries(vault_path: Path, master_password: str) -> list[dict]:
    envelope = _load_envelope(vault_path)
    plaintext = _decrypt(master_password, envelope)
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise VaultError(f"Vault decrypted but its contents are corrupt: {exc}")
    return data.get("entries", [])


def _save_entries(vault_path: Path, master_password: str, entries: list[dict]) -> None:
    plaintext = json.dumps({"entries": entries}, indent=2).encode("utf-8")
    _save_envelope(vault_path, _encrypt(master_password, plaintext))


def _find(entries: list[dict], site: str, username: str | None) -> list[dict]:
    site_lower = site.lower()
    return [
        e for e in entries
        if e["site"].lower() == site_lower
        and (username is None or e["username"] == username)
    ]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def cmd_init(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if vault_path.exists() and not args.force:
        print(f"Error: vault already exists at {vault_path} "
              f"(use --force to overwrite it).", file=sys.stderr)
        return 2
    master = _get_master_password("New master password: ")
    confirm = _get_master_password("Confirm master password: ")
    if master != confirm:
        print("Error: master passwords do not match.", file=sys.stderr)
        return 2
    if len(master) < MIN_MASTER_LENGTH:
        print(f"Error: master password must be at least "
              f"{MIN_MASTER_LENGTH} characters.", file=sys.stderr)
        return 2
    _save_entries(vault_path, master, [])
    print(f"Vault created at {vault_path}")
    print("AES-256-GCM, PBKDF2-HMAC-SHA256 "
          f"({KDF_ITERATIONS:,} iterations).")
    print("Your master password is not stored anywhere. "
          "If you forget it, the vault cannot be recovered.")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    master = _get_master_password()
    entries = _load_entries(vault_path, master)

    existing = _find(entries, args.site, args.username)
    if existing and not args.force:
        print(f"Error: an entry for {args.site} / {args.username} already "
              f"exists (use --force to replace it).", file=sys.stderr)
        return 2

    password = args.password
    generated = False
    if password is None:
        if generate_password is None:
            print("Error: password generator unavailable.", file=sys.stderr)
            return 2
        password = generate_password(20)
        generated = True

    # Warn (but do not refuse) if the stored password is weak.
    if score_password is not None and load_common_passwords is not None:
        analysis = score_password(password, load_common_passwords())
        if analysis["score"] < 60:
            print(f"Warning: this password scores only "
                  f"{analysis['score']}/100 ({analysis['verdict']}). "
                  f"Consider generating one instead.", file=sys.stderr)

    now = _now()
    entry = {
        "site": args.site,
        "username": args.username,
        "password": password,
        "notes": args.notes or "",
        "created_utc": next(
            (e["created_utc"] for e in existing), now),
        "updated_utc": now,
    }
    entries = [e for e in entries if e not in existing] + [entry]
    _save_entries(vault_path, master, entries)
    print(f"Saved entry for {args.site} / {args.username}.")
    if generated:
        print(f"Generated password: {password}")
        print("Copy it now -- it is not shown again by `list`.")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    master = _get_master_password()
    entries = _load_entries(vault_path, master)
    matches = _find(entries, args.site, args.username)
    if not matches:
        print(f"Error: no entry found for {args.site}"
              + (f" / {args.username}" if args.username else "") + ".",
              file=sys.stderr)
        return 2
    if len(matches) > 1:
        print(f"Error: {len(matches)} entries match {args.site}. "
              f"Specify --username. Usernames found:",
              file=sys.stderr)
        for entry in matches:
            print(f"  - {entry['username']}", file=sys.stderr)
        return 2
    entry = matches[0]
    print(f"Site:     {entry['site']}")
    print(f"Username: {entry['username']}")
    print(f"Password: {entry['password']}")
    if entry.get("notes"):
        print(f"Notes:    {entry['notes']}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    master = _get_master_password()
    entries = _load_entries(vault_path, master)
    if not entries:
        print("Vault is empty.")
        return 0
    # Passwords are NEVER shown here -- site and username only.
    print(f"\n{'Site':<30}  {'Username':<25}  Created (UTC)")
    print("-" * 78)
    for entry in sorted(entries, key=lambda e: e["site"].lower()):
        print(f"{entry['site']:<30}  {entry['username']:<25}  "
              f"{entry.get('created_utc', '')}")
    print(f"\n{len(entries)} entr{'y' if len(entries) == 1 else 'ies'} "
          f"(passwords not shown).")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    master = _get_master_password()
    entries = _load_entries(vault_path, master)
    matches = _find(entries, args.site, args.username)
    if not matches:
        print(f"Error: no entry found for {args.site}"
              + (f" / {args.username}" if args.username else "") + ".",
              file=sys.stderr)
        return 2
    if not args.yes:
        answer = input(
            f"Delete {len(matches)} entr{'y' if len(matches) == 1 else 'ies'} "
            f"for {args.site}? [y/N] "
        ).strip().lower()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return 1
    entries = [e for e in entries if e not in matches]
    _save_entries(vault_path, master, entries)
    print(f"Deleted {len(matches)} entr{'y' if len(matches) == 1 else 'ies'} "
          f"for {args.site}.")
    return 0


def cmd_change_master(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    current = _get_master_password("Current master password: ")
    entries = _load_entries(vault_path, current)
    new = _get_master_password("New master password: ")
    confirm = _get_master_password("Confirm new master password: ")
    if new != confirm:
        print("Error: new master passwords do not match.", file=sys.stderr)
        return 2
    if len(new) < MIN_MASTER_LENGTH:
        print(f"Error: master password must be at least "
              f"{MIN_MASTER_LENGTH} characters.", file=sys.stderr)
        return 2
    _save_entries(vault_path, new, entries)
    print("Master password changed. The vault was re-encrypted "
          "with a fresh salt and nonce.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local encrypted password vault (AES-256-GCM, "
                    "PBKDF2-HMAC-SHA256). The master password is asked "
                    "for on every run and never stored.",
        epilog="Vault file permissions are set to 0600 (owner only).",
    )
    parser.add_argument(
        "--vault", default=str(DEFAULT_VAULT),
        help=f"Vault file to use (default: {DEFAULT_VAULT}).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a new empty vault.")
    p_init.add_argument("--force", action="store_true",
                        help="Overwrite an existing vault file.")
    p_init.set_defaults(func=cmd_init)

    p_add = sub.add_parser("add", help="Add an entry (generates a "
                                       "password if --password is omitted).")
    p_add.add_argument("--site", required=True)
    p_add.add_argument("--username", required=True)
    p_add.add_argument("--password", default=None,
                       help="Password to store. If omitted, one is generated.")
    p_add.add_argument("--notes", default="")
    p_add.add_argument("--force", action="store_true",
                       help="Replace an existing entry for this site/user.")
    p_add.set_defaults(func=cmd_add)

    p_get = sub.add_parser("get", help="Show one entry (needs master password).")
    p_get.add_argument("--site", required=True)
    p_get.add_argument("--username", default=None)
    p_get.set_defaults(func=cmd_get)

    p_list = sub.add_parser("list", help="List sites + usernames (no passwords).")
    p_list.set_defaults(func=cmd_list)

    p_del = sub.add_parser("delete", help="Delete entry/entries for a site.")
    p_del.add_argument("--site", required=True)
    p_del.add_argument("--username", default=None)
    p_del.add_argument("--yes", action="store_true",
                       help="Skip the confirmation prompt.")
    p_del.set_defaults(func=cmd_delete)

    p_cm = sub.add_parser("change-master",
                          help="Change the master password (re-encrypts).")
    p_cm.set_defaults(func=cmd_change_master)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except VaultError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
