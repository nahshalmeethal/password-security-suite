#!/usr/bin/env python3
"""
Password Strength & Breach Checker
===================================

An intermediate-level CLI tool that:

1. Scores a password's strength (length, character variety,
   patterns, common passwords).
2. Calculates its Shannon-style entropy (bits) and estimates how
   long it would take to crack at several attacker speeds
   (including 10 billion guesses/second for an offline fast hash).
3. Detects weak patterns: repeated characters, sequences,
   keyboard walks (qwerty / 1qaz2wsx ...), years, and leet-speak
   versions of common passwords (p4ssw0rd).
4. Checks it against a local list of common passwords.
5. Checks Have I Been Pwned (HIBP) using k-anonymity:
   the password is SHA-1 hashed *locally* and only the first
   5 hex characters of the hash are sent to
   https://api.pwnedpasswords.com/range/<prefix>.
   The full password and the full hash NEVER leave this machine.
6. Generates diceware-style passphrases (wordlist.txt, 1024 words
   = 10 bits of entropy per word) and random passwords.
7. Batch-checks a file of passwords (one per line) and writes a
   JSON report containing only hashes/scores/verdicts -- never
   the passwords themselves.

The tool never stores a password. It is a local checker only --
no credential harvesting, no logging of passwords.

Usage:
    python password_checker.py --password 'MyPass123!'
    python password_checker.py                 # interactive prompt (hidden)
    python password_checker.py -p 'x' --no-breach
    python password_checker.py -p 'x' --json
    python password_checker.py -p 'x' --report report.json
    python password_checker.py --generate-passphrase [--words 5]
    python password_checker.py --generate-password [--length 20]
    python password_checker.py --batch passwords.txt [--no-breach]
                               [--report batch-report.json]
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import math
import os
import re
import secrets
import string
import sys
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Optional dependency: `requests` for the HIBP check.
# If it is missing, fall back to urllib from the standard library,
# so the tool still works with no extra install.
# ---------------------------------------------------------------------------
try:
    import requests  # type: ignore
except ImportError:  # pragma: no cover - exercised only without requests
    requests = None  # type: ignore

import urllib.error
import urllib.request

__version__ = "1.2.0"

HIBP_API_URL = "https://api.pwnedpasswords.com/range/{}"
DEFAULT_COMMON_PASSWORDS = Path(__file__).with_name("top-passwords.txt")
DEFAULT_WORDLIST = Path(__file__).with_name("wordlist.txt")

# Scoring weights (out of 100).
LENGTH_POINTS = {8: 10, 12: 20, 16: 25, 20: 30}  # length >= key -> points

# ---------------------------------------------------------------------------
# Crack-time estimation.
# Assumptions (stated in the output so the numbers are honest):
#   * The attacker must try, on average, half the key space:
#     2 ** (entropy_bits - 1) guesses.
#   * Online attack: a login form that rate-limits to ~10 guesses/sec.
#   * Offline, fast hash (MD5 / SHA-1 / NTLM on a GPU rig):
#     10 billion (10**10) guesses/sec.
#   * Offline, slow hash (bcrypt / Argon2 with sane cost):
#     ~10,000 guesses/sec.
# Real attackers vary; these are order-of-magnitude estimates, and
# they assume a *random* password. A password built from common words
# or personal data falls far faster than its entropy suggests.
# ---------------------------------------------------------------------------
CRACK_SCENARIOS = (
    ("Online attack (rate-limited login)", 10),
    ("Offline attack, fast hash (10 billion guesses/sec)", 10_000_000_000),
    ("Offline attack, slow hash like bcrypt (10,000 guesses/sec)", 10_000),
)


def format_duration(seconds: float) -> str:
    """Turn a number of seconds into a human-readable duration."""
    if seconds < 1:
        return "less than 1 second"
    if seconds < 60:
        return f"{seconds:.1f} seconds" if seconds < 10 else f"{seconds:.0f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 48:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 100:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years:,.0f} years"
    return "centuries (effectively uncrackable by brute force)"


def estimate_crack_time(entropy_bits: float) -> dict:
    """Estimate crack time at several attacker speeds.

    Returns {"assumption": str, "scenarios": {label: {...}}}.
    The headline scenario is the offline fast-hash attack at
    10 billion guesses per second.
    """
    if entropy_bits <= 0:
        average_guesses = 0.0
    else:
        average_guesses = 2 ** (entropy_bits - 1)

    scenarios: dict[str, dict] = {}
    for label, guesses_per_second in CRACK_SCENARIOS:
        seconds = average_guesses / guesses_per_second if average_guesses else 0.0
        scenarios[label] = {
            "guesses_per_second": guesses_per_second,
            "seconds": seconds,
            "human": format_duration(seconds),
        }

    return {
        "assumption": (
            "Average guesses needed = 2^(entropy-1); assumes a random "
            "password. Passwords built from words, names or dates fall "
            "much faster than their entropy suggests."
        ),
        "average_guesses": average_guesses,
        "scenarios": scenarios,
    }


# ---------------------------------------------------------------------------
# Strength analysis
# ---------------------------------------------------------------------------
def character_pool_size(password: str) -> int:
    """Size of the character set the password draws from.

    Used for the entropy estimate: log2(pool ^ length).
    """
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)  # 32
    if any(not c.isascii() for c in password):
        pool += 100  # rough allowance for non-ASCII characters
    return pool


def calculate_entropy(password: str) -> float:
    """Entropy in bits: length * log2(pool size). Returns 0 for empty input."""
    if not password:
        return 0.0
    pool = character_pool_size(password)
    if pool <= 1:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


# Keyboard rows (QWERTY) and common diagonal / column walks.
# A "walk" is 4+ keys in a row on the keyboard, e.g. "qwer", "1qaz".
KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
KEYBOARD_WALKS = (
    # diagonals / columns and other well-known walks
    "qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "ikm",
    "1qaz", "2wsx", "3edc", "4rfv", "qazwsx", "zaq", "xsw", "cde",
    "1q2w3e", "qwe123", "123qwe", "qwerty", "asdfgh", "zxcvbn",
)

# Leet-speak substitutions, used to unmask "p4ssw0rd" -> "password".
LEET_MAP = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
     "@": "a", "$": "s", "!": "i", "+": "t"}
)
LEET_CHARS = set("013457@$!+")


def _leet_normalize(password: str) -> str:
    """Replace common leet substitutions with the plain letter."""
    return password.lower().translate(LEET_MAP)


def find_patterns(password: str, common_passwords: set[str] | None = None) -> list[str]:
    """Detect weak patterns. Returns a list of human-readable findings."""
    findings: list[str] = []
    lowered = password.lower()

    # Repeated character, e.g. "aaa" or "111"
    if re.search(r"(.)\1{2,}", password):
        findings.append("repeated characters (e.g. 'aaa' or '111')")

    # Repeated chunk, e.g. "abcabc" or "qweqwe"
    if re.search(r"(.{3,})\1", password):
        findings.append("repeated pattern (e.g. 'abcabc')")

    # Sequential characters, e.g. "abc", "123", "xyz", "789"
    sequences = (
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    )
    for seq in sequences:
        for i in range(len(seq) - 2):
            if seq[i : i + 3] in lowered:
                findings.append(f"sequential characters (e.g. '{seq[i:i+3]}')")
                break

    # Keyboard walk: 4+ keys in a row on one keyboard row, or a
    # known diagonal/column walk (e.g. "qwer", "1qaz", "wsx").
    # Report only the longest walk found, to keep the output tidy.
    walks_found: list[str] = []
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            chunk = row[i : i + 4]
            if chunk in lowered or chunk[::-1] in lowered:
                walks_found.append(chunk)
                break
    for walk in KEYBOARD_WALKS:
        if walk in lowered:
            walks_found.append(walk)
    if walks_found:
        longest_walk = max(walks_found, key=len)
        findings.append(f"keyboard walk (e.g. '{longest_walk}')")

    # Leet-speak version of a common password, e.g. "p4ssw0rd".
    # Only checked when the password actually uses substitutions, and
    # only counts when a substitution sits *inside* the matched word
    # (so "password123" is not flagged just because it ends in "1").
    # The longest matching common password wins ("password", not "pass").
    if common_passwords and any(c in LEET_CHARS for c in password):
        plain = _leet_normalize(password)
        leet_matches: list[str] = []
        for common in sorted(common_passwords):
            if len(common) < 4 or common not in plain:
                continue
            start = 0
            while True:
                idx = plain.find(common, start)
                if idx < 0:
                    break
                original_slice = lowered[idx : idx + len(common)]
                plain_slice = plain[idx : idx + len(common)]
                substituted = any(
                    orig in LEET_CHARS
                    and _leet_normalize(orig) == plain_char
                    for orig, plain_char in zip(original_slice, plain_slice)
                )
                if substituted:
                    leet_matches.append(common)
                    break
                start = idx + 1
        if leet_matches:
            longest = max(leet_matches, key=len)
            findings.append(
                f"leet-speak version of common password '{longest}' "
                f"(e.g. 'p4ssw0rd')"
            )

    # Common date-like suffix, e.g. "password2024"
    if re.search(r"(19|20)\d{2}$", password):
        findings.append("ends with a year (common pattern)")

    # Only letters or only digits
    if password.isalpha():
        findings.append("contains only letters")
    elif password.isdigit():
        findings.append("contains only digits")

    # Keep the list de-duplicated and short.
    return sorted(set(findings))


def load_common_passwords(path: Path = DEFAULT_COMMON_PASSWORDS) -> set[str]:
    """Load the local common-password list (lower-cased, one per line)."""
    try:
        return {
            line.strip().lower()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
    except FileNotFoundError:
        return set()


def score_password(
    password: str, common_passwords: set[str]
) -> dict:
    """Score a password 0-100 and return the full breakdown.

    Scoring:
      * Length: up to 30 points (8/12/16/20+ chars)
      * Variety: up to 40 points (10 each for lower, upper, digit, symbol)
      * Entropy bonus: up to 20 points (scaled, >= 80 bits = full)
      * Penalties: -15 per weak pattern (max -30), -30 if common
    """
    score = 0
    breakdown: dict[str, int | str] = {}

    # --- Length (max 30) ---
    length_points = 0
    for threshold, points in sorted(LENGTH_POINTS.items()):
        if len(password) >= threshold:
            length_points = points
    score += length_points
    breakdown["length"] = length_points

    # --- Character variety (max 40) ---
    variety = 0
    for label, present in (
        ("lowercase", any(c.islower() for c in password)),
        ("uppercase", any(c.isupper() for c in password)),
        ("digits", any(c.isdigit() for c in password)),
        ("symbols", any(c in string.punctuation for c in password)),
    ):
        if present:
            variety += 10
            breakdown[label] = 10
        else:
            breakdown[label] = 0
    score += variety

    # --- Entropy bonus (max 20) ---
    entropy = calculate_entropy(password)
    entropy_points = min(20, int(entropy / 80 * 20)) if entropy else 0
    score += entropy_points
    breakdown["entropy_bonus"] = entropy_points

    # --- Penalties ---
    patterns = find_patterns(password, common_passwords)
    pattern_penalty = -min(30, 15 * len(patterns))
    score += pattern_penalty

    is_common = password.lower() in common_passwords
    # Also flag passwords that merely *contain* a common password,
    # e.g. "password123" contains "password". Longest match wins.
    common_match = None
    if is_common:
        common_match = password.lower()
    else:
        contained = [
            common for common in common_passwords
            if len(common) >= 4 and common in password.lower()
        ]
        if contained:
            common_match = max(contained, key=len)
    common_penalty = -30 if common_match else 0
    score += common_penalty

    score = max(0, min(100, score))

    if score >= 80:
        verdict = "Strong"
    elif score >= 60:
        verdict = "Good"
    elif score >= 40:
        verdict = "Moderate"
    elif score >= 20:
        verdict = "Weak"
    else:
        verdict = "Very Weak"

    return {
        "score": score,
        "verdict": verdict,
        "length": len(password),
        "entropy_bits": entropy,
        "character_pool_size": character_pool_size(password),
        "crack_time": estimate_crack_time(entropy),
        "is_common_password": bool(common_match),
        "common_match": common_match,
        "patterns": patterns,
        "breakdown": breakdown,
    }


# ---------------------------------------------------------------------------
# HIBP breach check (k-anonymity)
# ---------------------------------------------------------------------------
def _fetch_range(prefix: str, timeout: int = 10) -> str:
    """Fetch the HIBP range for a 5-char hash prefix.

    Uses `requests` when available, otherwise stdlib urllib.
    Raises on network / HTTP errors so the caller can report them.
    """
    url = HIBP_API_URL.format(prefix)
    headers = {"User-Agent": "password-security-suite (educational tool)"}
    if requests is not None:
        response = requests.get(url, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response.text
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


def check_breach(password: str, timeout: int = 10) -> dict:
    """Check HIBP with k-anonymity.

    Returns {"checked": True, "breach_count": N} on success, or
    {"checked": False, "error": "..."} when offline / unavailable.
    Only the first 5 chars of the SHA-1 hash are ever sent.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        body = _fetch_range(prefix, timeout=timeout)
    except Exception as exc:  # network down, DNS failure, HTTP error, ...
        return {
            "checked": False,
            "breach_count": None,
            "error": f"Could not reach Have I Been Pwned ({exc}). "
            "Check your internet connection and try again.",
            "hash_prefix_sent": prefix,
        }

    for line in body.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip().upper() == suffix:
            return {
                "checked": True,
                "breach_count": int(count.strip()),
                "error": None,
                "hash_prefix_sent": prefix,
            }
    return {"checked": True, "breach_count": 0, "error": None,
            "hash_prefix_sent": prefix}


# ---------------------------------------------------------------------------
# Generators: diceware-style passphrases and random passwords
# ---------------------------------------------------------------------------
def load_wordlist(path: Path = DEFAULT_WORDLIST) -> list[str]:
    """Load the diceware wordlist (one word per line, #-comments skipped)."""
    try:
        return [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    except FileNotFoundError:
        return []


def generate_passphrase(
    num_words: int = 5, separator: str = "-", wordlist: list[str] | None = None
) -> dict:
    """Generate a diceware-style passphrase from random words.

    Uses `secrets` (cryptographically secure randomness). Words are
    drawn without replacement, so no word repeats. Entropy is
    log2(P(wordlist_size, num_words)) -- permutations, since draws
    are without replacement; with the bundled 1024-word list, 5 words
    is ~50 bits.
    """
    words = wordlist if wordlist is not None else load_wordlist()
    if not words:
        raise FileNotFoundError(f"Wordlist not found: {DEFAULT_WORDLIST}")
    if num_words < 3:
        raise ValueError("Use at least 3 words for a passphrase.")
    if num_words > len(words):
        raise ValueError(
            f"Cannot pick {num_words} distinct words from a "
            f"{len(words)}-word list."
        )
    chosen = secrets.SystemRandom().sample(words, num_words)
    entropy = round(math.log2(math.perm(len(words), num_words)), 2)
    return {
        "passphrase": separator.join(chosen),
        "words": num_words,
        "wordlist_size": len(words),
        "entropy_bits": entropy,
        "separator": separator,
    }


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Generate a random password with `secrets`.

    Guarantees at least one lowercase, one uppercase, one digit,
    and (if symbols) one symbol, then shuffles the result.
    """
    if length < 8:
        raise ValueError("Generated passwords should be at least 8 characters.")
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += string.punctuation
    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
    ]
    if symbols:
        required.append(secrets.choice(string.punctuation))
    rest = [secrets.choice(alphabet) for _ in range(length - len(required))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ---------------------------------------------------------------------------
# Batch checking
# ---------------------------------------------------------------------------
BATCH_WARNING = (
    "WARNING: the input file contains plaintext passwords. "
    "Delete it securely when done (e.g. `shred -u <file>`), never commit "
    "it, and never share it. This report contains only SHA-256 hashes, "
    "scores and verdicts -- never the passwords themselves. Note that "
    "SHA-256 hashes of weak passwords can still be cracked, so treat "
    "this report as sensitive too."
)


def batch_check(passwords: list[str], check_online: bool = True) -> dict:
    """Analyse many passwords. Returns a report dict.

    Each entry carries only the SHA-256 hash of the password plus its
    score/verdict/entropy/patterns/breach result -- the password
    itself is never stored in the report.
    """
    common = load_common_passwords()
    results = []
    for password in passwords:
        analysis = score_password(password, common)
        breach = (
            check_breach(password) if check_online
            else {"checked": False, "breach_count": None,
                  "error": "Skipped (--no-breach).", "hash_prefix_sent": None}
        )
        results.append({
            "sha256": hashlib.sha256(password.encode("utf-8")).hexdigest(),
            "length": analysis["length"],
            "score": analysis["score"],
            "verdict": analysis["verdict"],
            "entropy_bits": analysis["entropy_bits"],
            # Only a boolean here, never the matched word: for an exact
            # match the common password IS the password, and it must
            # never appear in a report.
            "is_common_password": analysis["is_common_password"],
            "patterns": analysis["patterns"],
            "breach_checked": breach["checked"],
            "breach_count": breach["breach_count"],
        })

    verdict_counts: dict[str, int] = {}
    for entry in results:
        verdict_counts[entry["verdict"]] = verdict_counts.get(entry["verdict"], 0) + 1
    breached = sum(1 for e in results if e["breach_count"])
    weakest = min(results, key=lambda e: e["score"]) if results else None

    return {
        "tool": "password-security-suite",
        "report_type": "batch",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "warning": BATCH_WARNING,
        "summary": {
            "total": len(results),
            "verdict_counts": verdict_counts,
            "breached": breached,
            "average_score": round(
                sum(e["score"] for e in results) / len(results), 1
            ) if results else 0,
            "weakest_sha256_prefix": weakest["sha256"][:12] if weakest else None,
            "weakest_score": weakest["score"] if weakest else None,
        },
        "results": results,
    }


def print_batch_table(report: dict) -> None:
    """Print the batch results as a plain-text table (no passwords)."""
    print(f"\n{'#':>3}  {'SHA-256 (first 12)':<18}  {'Len':>3}  "
          f"{'Score':>5}  {'Verdict':<10}  {'Entropy':>7}  Breach")
    print("-" * 78)
    for i, entry in enumerate(report["results"], 1):
        if entry["breach_checked"]:
            breach = f"{entry['breach_count']:,}" if entry["breach_count"] else "clean"
        else:
            breach = "not checked"
        print(f"{i:>3}  {entry['sha256'][:12]:<18}  {entry['length']:>3}  "
              f"{entry['score']:>5}  {entry['verdict']:<10}  "
              f"{entry['entropy_bits']:>7}  {breach}")
    summary = report["summary"]
    print("-" * 78)
    print(f"Total: {summary['total']}  |  Average score: {summary['average_score']}  |  "
          f"Breached: {summary['breached']}")
    print(f"Verdicts: {summary['verdict_counts']}")


def write_report(report: dict, path: Path) -> None:
    """Write a JSON report to disk (creates parent dirs as needed)."""
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def print_human_report(result: dict) -> None:
    """Print the friendly text report (never prints the password itself)."""
    analysis = result["analysis"]
    bar_len = 20
    filled = int(analysis["score"] / 100 * bar_len)
    bar = "#" * filled + "-" * (bar_len - filled)

    print(f"\nPassword strength: {analysis['verdict']} "
          f"({analysis['score']}/100)")
    print(f"[{bar}]")
    print(f"Length:          {analysis['length']} characters")
    print(f"Entropy:         {analysis['entropy_bits']} bits "
          f"(pool size: {analysis['character_pool_size']})")

    # Crack-time estimates (headline: offline fast-hash attack).
    crack = analysis["crack_time"]
    fast = crack["scenarios"]["Offline attack, fast hash (10 billion guesses/sec)"]
    print(f"Crack time:      ~{fast['human']} offline at 10 billion "
          f"guesses/sec (fast hash)")
    for label, scenario in crack["scenarios"].items():
        if "10 billion" in label:
            continue
        print(f"                 ~{scenario['human']} ({label.lower()})")
    print(f"                 (assumes a random password; "
          f"avg. {crack['average_guesses']:,.0f} guesses)")

    print(f"Common password: {'YES - ' + repr(analysis['common_match']) if analysis['is_common_password'] else 'No'}")
    if analysis["patterns"]:
        print("Weak patterns:")
        for pattern in analysis["patterns"]:
            print(f"  - {pattern}")
    else:
        print("Weak patterns:   None detected")

    breach = result["breach"]
    if breach["checked"]:
        if breach["breach_count"]:
            print(f"\n[!] BREACH FOUND: this password appeared in "
                  f"{breach['breach_count']:,} data breaches "
                  f"(Have I Been Pwned). Change it immediately.")
        else:
            print("\n[+] No breach found: this password was not found in "
                  "Have I Been Pwned.")
    else:
        print(f"\n[?] Breach check skipped/unavailable: {breach['error']}")

    if analysis["score"] < 80:
        print("\nTips: use 16+ characters, mix upper/lowercase, digits and "
              "symbols, and avoid common words, years and sequences. "
              "Or use a passphrase: "
              "`python3 password_checker.py --generate-passphrase`.")


def analyse(password: str, check_online: bool = True) -> dict:
    """Run the full analysis and return a JSON-serialisable dict."""
    common = load_common_passwords()
    analysis = score_password(password, common)
    breach = (
        check_breach(password) if check_online
        else {"checked": False, "breach_count": None,
              "error": "Skipped (--no-breach).", "hash_prefix_sent": None}
    )
    return {"analysis": analysis, "breach": breach}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score password strength, estimate crack time, check "
                    "Have I Been Pwned (k-anonymity: only 5 hash chars are "
                    "sent), generate passphrases, and batch-check files.",
        epilog="The password is never stored or sent in full.",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"%(prog)s {__version__}",
        help="Show the suite version and exit.",
    )
    parser.add_argument(
        "-p", "--password", default=None,
        help="Password to check. If omitted, you will be prompted "
             "(input hidden).",
    )
    parser.add_argument(
        "--no-breach", action="store_true",
        help="Skip the online Have I Been Pwned check.",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Print the result as JSON instead of a human-readable report.",
    )
    parser.add_argument(
        "--report", default=None, metavar="FILE",
        help="Also write the result as a JSON report to FILE.",
    )
    parser.add_argument(
        "--generate-passphrase", action="store_true",
        help="Generate a diceware-style passphrase and exit.",
    )
    parser.add_argument(
        "--words", type=int, default=5, metavar="N",
        help="Number of words in a generated passphrase (default: 5).",
    )
    parser.add_argument(
        "--separator", default="-",
        help="Word separator for a generated passphrase (default: '-').",
    )
    parser.add_argument(
        "--generate-password", action="store_true",
        help="Generate a random password and exit.",
    )
    parser.add_argument(
        "--length", type=int, default=20, metavar="N",
        help="Length of a generated password (default: 20).",
    )
    parser.add_argument(
        "--no-symbols", action="store_true",
        help="Leave symbols out of a generated password.",
    )
    parser.add_argument(
        "--batch", default=None, metavar="FILE",
        help="Check every password in FILE (one per line), print a table "
             "and write a JSON report (hashes/scores only, never the "
             "passwords). Use --report to choose the report file, "
             "otherwise batch-report.json is written.",
    )
    args = parser.parse_args(argv)

    # --- Generators (exit after printing) ---
    if args.generate_passphrase:
        try:
            result = generate_passphrase(args.words, args.separator)
        except (FileNotFoundError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(result["passphrase"])
        print(f"({result['words']} words, {result['entropy_bits']} bits of "
              f"entropy from a {result['wordlist_size']}-word list)")
        return 0

    if args.generate_password:
        try:
            password = generate_password(args.length, symbols=not args.no_symbols)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(password)
        analysis = score_password(password, load_common_passwords())
        print(f"(score: {analysis['score']}/100, "
              f"{analysis['entropy_bits']} bits, {analysis['verdict']})")
        return 0

    # --- Batch mode ---
    if args.batch:
        batch_path = Path(args.batch)
        if not batch_path.is_file():
            print(f"Error: batch file not found: {args.batch}", file=sys.stderr)
            return 2
        passwords = [
            line.strip()
            for line in batch_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if not passwords:
            print(f"Error: no passwords found in {args.batch}.", file=sys.stderr)
            return 2
        print(f"Checking {len(passwords)} password(s) from {args.batch} ...")
        print(BATCH_WARNING)
        report = batch_check(passwords, check_online=not args.no_breach)
        print_batch_table(report)
        report_path = Path(args.report) if args.report else Path("batch-report.json")
        write_report(report, report_path)
        print(f"\nJSON report written to {report_path} "
              f"(hashes/scores/verdicts only -- no passwords).")
        if report["summary"]["breached"] or report["summary"]["average_score"] < 40:
            return 1
        return 0

    # --- Single-password mode (original behaviour) ---
    password = args.password
    if password is None:
        try:
            password = getpass.getpass("Enter password to check: ")
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.", file=sys.stderr)
            return 1

    if not password:
        print("Error: empty password. Nothing to check.", file=sys.stderr)
        return 2

    result = analyse(password, check_online=not args.no_breach)

    if args.report:
        report = {
            "tool": "password-security-suite",
            "report_type": "single",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            **result,
        }
        write_report(report, Path(args.report))
        print(f"JSON report written to {args.report}", file=sys.stderr)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_human_report(result)

    # Exit code: 0 = strong / no breach, 1 = weak or breached.
    # Useful for scripts; the report itself always prints.
    if result["analysis"]["score"] < 40 or (
        result["breach"]["checked"] and result["breach"]["breach_count"]
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
