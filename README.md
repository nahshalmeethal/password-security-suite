# 01 — Password Security Suite

**Version: v1.0.0** | MIT License | Python 3.10+

A Python 3.10+ toolkit for password security: score a password, estimate
how long it would take to crack, check it against local common-password
lists and Have I Been Pwned, generate strong passphrases and passwords,
batch-check a file of passwords, store credentials in a local encrypted
vault, and check passwords through a minimal web UI — without ever sending
a password (or its full hash) anywhere.

## Changelog

### v1.0.0 — 2026-12-07
- Initial release.
- Password strength scoring (0–100), entropy and crack-time estimates.
- Pattern detection: repeats, sequences, keyboard walks, leet-speak, trailing years.
- Local common-password check (101 entries) and HIBP breach check via k-anonymity.
- Diceware-style passphrase generator and random password generator.
- Batch checking with JSON reports (hashes only, no passwords).
- Encrypted vault: AES-256-GCM, PBKDF2-HMAC-SHA256 (600,000 iterations).
- Minimal Flask web UI (localhost only) + JSON API.

## What it does

| Feature | How |
|---|---|
| **Strength score (0–100)** | Length (up to 30), character variety — lowercase / uppercase / digits / symbols (up to 40), entropy bonus (up to 20), minus penalties for weak patterns and common passwords |
| **Entropy** | `length × log2(character-pool size)`, in bits |
| **Crack-time estimate** | Average guesses `2^(entropy-1)` at three attacker speeds: online rate-limited login (10 guesses/sec), offline fast hash (10 billion guesses/sec), offline slow hash like bcrypt (10,000 guesses/sec). Assumptions are printed with every result. |
| **Pattern detection** | Repeated characters (`aaa`), repeated chunks (`abcabc`), sequences (`abc`, `123`), **keyboard walks** (`qwerty`, `1qaz`, `wsx`, reversed walks), trailing years, letters-only / digits-only, and **leet-speak** versions of common passwords (`p4ssw0rd` → `password`) |
| **Common passwords** | Checked against `top-passwords.txt` (101 common passwords, local only). Also flags passwords that merely *contain* a common password, e.g. `password123` |
| **Breach check** | Have I Been Pwned, via **k-anonymity**: the password is SHA-1 hashed locally and **only the first 5 hex characters** of the hash are sent to `https://api.pwnedpasswords.com/range/<prefix>`. The returned suffix list is matched locally. The full password and full hash never leave your machine. Offline, it fails gracefully and the local checks still run. |
| **Passphrase generator** | Diceware-style, from `wordlist.txt` (1024 words = 10 bits/word): 4 words ≈ 40 bits, 5 ≈ 50 bits, 6 ≈ 60 bits. Uses `secrets`, draws without replacement |
| **Random password generator** | `secrets`-based, guaranteed mixed character classes |
| **Batch check** | One password per line from a file; prints a table and writes a JSON report with **only SHA-256 hashes, scores and verdicts — never the passwords**. Warns about handling the input file securely. |
| **JSON reports** | `--report report.json` for single checks and batch runs |
| **Encrypted vault** | `vault.py`: AES-256-GCM (`cryptography`), PBKDF2-HMAC-SHA256 with 600,000 iterations, master password never stored, `init` / `add` / `get` / `list` / `delete` / `change-master`. `list` never shows passwords. |
| **Web UI** | `app.py`: minimal black/white Flask UI on localhost only, plus a JSON API (`POST /api/check`). Optional — the CLI and vault work without Flask. |

## Architecture

```text
password-security-suite/
├── password_checker.py   # CLI + all analysis: scoring, entropy, crack time,
│                         # patterns, HIBP k-anonymity, generators, batch mode
├── vault.py              # Encrypted vault CLI (AES-256-GCM + PBKDF2-HMAC-SHA256)
├── app.py                # Optional Flask web UI (localhost only) + JSON API
├── top-passwords.txt     # 101 common passwords (local check)
├── wordlist.txt          # 1024-word diceware list (10 bits per word)
├── sample-passwords.txt  # Demo passwords for --batch (fake examples only)
├── requirements.txt      # requests, cryptography, flask
├── demo.sh               # Demo script covering every feature
├── sample-run.txt        # Saved output of the demo
├── LICENSE               # MIT (Copyright © 2026 Abdullah Nahshal Mohammad)
└── .gitignore            # Ignores vault files, reports, venv, caches
```

Design notes:

- `password_checker.py` is the core library as well as the CLI: `vault.py`
  and `app.py` import its scoring and generator functions instead of
  re-implementing them.
- No component stores a password. The checker analyses in memory; the
  batch report stores hashes only; the vault stores ciphertext only.
- The vault file is a JSON envelope (`format`, `kdf`, `iterations`,
  `salt`, `nonce`, `ciphertext` — binary fields base64). Every save uses a
  fresh random salt and nonce; the file is created with mode `0600`.
- Dependencies are layered: the checker needs nothing beyond the standard
  library (`requests` is optional, `urllib` is the fallback); the vault
  needs `cryptography`; the web UI needs `flask`. Each tool fails with a
  clear install message when its dependency is missing instead of
  silently degrading — except the breach check, which degrades to
  "unavailable" and keeps the local checks running.

## Privacy

- A password is **never stored, logged, or written to disk** by the checker.
- The breach check sends only 5 hash characters — HIBP cannot reconstruct
  your password from that.
- Batch reports contain SHA-256 hashes, scores and verdicts only. Note
  that a SHA-256 hash of a *weak* password can still be cracked, so treat
  a report as sensitive too. Pattern labels in a report contain generic
  example fragments (e.g. `'qwerty'`, `'123'`) from the detector — never
  the password itself.
- The vault's master password is asked for on every run (hidden input)
  and never stored. If you forget it, the vault cannot be recovered.
  `PSS_VAULT_MASTER` exists only for automated tests — never use it in
  real use, it leaks the master password to the process environment.

## Install

```bash
cd password-security-suite
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

- `requests` is optional (stdlib `urllib` fallback for the breach check).
- `cryptography` is required only for the vault. There is deliberately no
  stdlib fallback — implementing AES by hand would be inventing crypto.
- `flask` is optional, only for the web UI.

## Usage

### Check one password

```bash
# Interactive prompt (input hidden)
python3 password_checker.py

# Check a password directly
python3 password_checker.py --password 'MyPass123!'

# Skip the online breach check (fully offline)
python3 password_checker.py --password 'MyPass123!' --no-breach

# Machine-readable output
python3 password_checker.py --password 'MyPass123!' --json

# Also write a JSON report to a file
python3 password_checker.py --password 'MyPass123!' --report report.json
```

Exit code: `0` = strong and not breached, `1` = weak (score < 40) or
breached, `2` = usage error (empty password, missing file, ...).

### Generate a passphrase or password

```bash
# 5-word diceware passphrase (~50 bits of entropy)
python3 password_checker.py --generate-passphrase

# 4 or 6 words, custom separator
python3 password_checker.py --generate-passphrase --words 6
python3 password_checker.py --generate-passphrase --words 4 --separator '_'

# Random 20-character password (uses `secrets`)
python3 password_checker.py --generate-password
python3 password_checker.py --generate-password --length 32 --no-symbols
```

### Batch-check a file

```bash
# One password per line; prints a table and writes batch-report.json
python3 password_checker.py --batch sample-passwords.txt --no-breach

# Choose the report file, and check breaches online (slower)
python3 password_checker.py --batch sample-passwords.txt --report audit.json
```

> **Warning:** the input file contains plaintext passwords. Delete it
> securely when done (`shred -u <file>`), never commit it, and never
> share the report — its SHA-256 hashes of weak passwords can be cracked.

### Encrypted vault

```bash
# Create a vault (asks for a new master password, twice)
python3 vault.py init

# Add an entry -- generates a strong password if you omit --password
python3 vault.py add --site example.com --username alice
python3 vault.py add --site example.com --username alice --password 'x'

# Show one entry (asks for the master password)
python3 vault.py get --site example.com

# List sites + usernames only -- passwords are never shown
python3 vault.py list

# Delete (asks for confirmation unless --yes)
python3 vault.py delete --site example.com --yes

# Change the master password (re-encrypts with a fresh salt + nonce)
python3 vault.py change-master

# Use a different vault file
python3 vault.py --vault /path/to/vault.enc list
```

The master password is prompted (hidden) on every run. A wrong master
password fails decryption with `Error: Wrong master password, or the
vault file is corrupted.` and exit code 2.

### Web UI

```bash
pip install flask
python3 app.py
# open http://127.0.0.1:5000
```

Minimal black/white page: a form to check one password (score, entropy,
crack time, patterns, breach result), plus passphrase/password
generation. JSON API:

```bash
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"password":"password123","breach":false}' \
  http://127.0.0.1:5000/api/check
curl -s http://127.0.0.1:5000/api/health
```

The server binds to `127.0.0.1` only — never expose it on a network, it
receives passwords in plaintext over HTTP.

## Sample output

### Weak password (with crack time + patterns)

```text
$ python3 password_checker.py --password 'password123' --no-breach

Password strength: Very Weak (0/100)
[--------------------]
Length:          11 characters
Entropy:         56.87 bits (pool size: 36)
Crack time:      ~76.2 days offline at 10 billion guesses/sec (fast hash)
                 ~centuries (effectively uncrackable by brute force) (online attack (rate-limited login))
                 ~208,661 years (offline attack, slow hash like bcrypt (10,000 guesses/sec))
                 (assumes a random password; avg. 65,848,495,659,720,976 guesses)
Common password: YES - 'password123'
Weak patterns:
  - sequential characters (e.g. '123')

[?] Breach check skipped/unavailable: Skipped (--no-breach).

Tips: use 16+ characters, mix upper/lowercase, digits and symbols, and avoid common words, years and sequences. Or use a passphrase: `python3 password_checker.py --generate-passphrase`.
```

### Keyboard walk + leet-speak

```text
$ python3 password_checker.py --password 'qwerty123' --no-breach
Password strength: Very Weak (0/100)
Weak patterns:
  - keyboard walk (e.g. 'qwerty')
  - sequential characters (e.g. '123')
  - sequential characters (e.g. 'qwe')

$ python3 password_checker.py --password 'P4ssw0rd!' --no-breach
Password strength: Moderate (49/100)
Weak patterns:
  - leet-speak version of common password 'password' (e.g. 'p4ssw0rd')
```

### Generators

```text
$ python3 password_checker.py --generate-passphrase
dwarf-metal-gray-ground-look
(5 words, 49.99 bits of entropy from a 1024-word list)

$ python3 password_checker.py --generate-password
ZgC>4la^r/qp>@-Jr7I1
(score: 90/100, 131.09 bits, Strong)
```

### Batch check

```text
$ python3 password_checker.py --batch sample-passwords.txt --no-breach --report batch-report.json
Checking 7 password(s) from sample-passwords.txt ...
WARNING: the input file contains plaintext passwords. ...

  #  SHA-256 (first 12)  Len  Score  Verdict     Entropy  Breach
------------------------------------------------------------------------------
  1  ef92b778bafe         11      0  Very Weak     56.87  not checked
  2  daaad6e5604e          9      0  Very Weak     46.53  not checked
  3  5eb17629503c         20     90  Strong       131.09  not checked
  ...
Total: 7  |  Average score: 29.9  |  Breached: 0
Verdicts: {'Very Weak': 4, 'Strong': 1, 'Good': 1, 'Moderate': 1}

JSON report written to batch-report.json (hashes/scores/verdicts only -- no passwords).
```

### JSON output

```bash
$ python3 password_checker.py --password 'password123' --no-breach --json
```

```json
{
  "analysis": {
    "score": 0,
    "verdict": "Very Weak",
    "length": 11,
    "entropy_bits": 56.87,
    "character_pool_size": 36,
    "crack_time": {
      "assumption": "Average guesses needed = 2^(entropy-1); assumes a random password. ...",
      "average_guesses": 6.5848495659720976e+19,
      "scenarios": {
        "Online attack (rate-limited login)": {
          "guesses_per_second": 10,
          "human": "centuries (effectively uncrackable by brute force)"
        },
        "Offline attack, fast hash (10 billion guesses/sec)": {
          "guesses_per_second": 10000000000,
          "human": "76.2 days"
        },
        "Offline attack, slow hash like bcrypt (10,000 guesses/sec)": {
          "guesses_per_second": 10000,
          "human": "208,661 years"
        }
      }
    },
    "is_common_password": true,
    "common_match": "password123",
    "patterns": ["sequential characters (e.g. '123')"],
    "breakdown": {
      "length": 10,
      "lowercase": 10,
      "uppercase": 0,
      "digits": 10,
      "symbols": 0,
      "entropy_bonus": 14
    }
  },
  "breach": {
    "checked": false,
    "breach_count": null,
    "error": "Skipped (--no-breach).",
    "hash_prefix_sent": null
  }
}
```

### Vault

```text
$ python3 vault.py init
Vault created at vault.enc
AES-256-GCM, PBKDF2-HMAC-SHA256 (600,000 iterations).
Your master password is not stored anywhere. If you forget it, the vault cannot be recovered.

$ python3 vault.py add --site demo.example.com --username demo-user
Saved entry for demo.example.com / demo-user.
Generated password: $)"r]J4X=;\^TMEB2?d6
Copy it now -- it is not shown again by `list`.

$ python3 vault.py list

Site                            Username                   Created (UTC)
------------------------------------------------------------------------------
demo.example.com                demo-user                  2026-12-06T18:32:02+00:00

1 entry (passwords not shown).
```

## Demo

Run the included demo (checker, patterns, generators, batch, JSON,
online breach check, vault, web UI smoke test):

```bash
bash demo.sh
```

Or see a saved run in [`sample-run.txt`](sample-run.txt).

## Files

| File | Purpose |
|---|---|
| `password_checker.py` | The core tool + CLI — scoring, entropy, crack time, patterns, HIBP k-anonymity, generators, batch mode, JSON reports |
| `vault.py` | Encrypted vault CLI (AES-256-GCM, PBKDF2-HMAC-SHA256) |
| `app.py` | Optional Flask web UI (localhost) + JSON API |
| `top-passwords.txt` | 101 common passwords for the local check |
| `wordlist.txt` | 1024-word diceware list for passphrases (10 bits/word) |
| `sample-passwords.txt` | Demo passwords for `--batch` (fake examples only) |
| `requirements.txt` | `requests` (optional), `cryptography` (vault), `flask` (web UI, optional) |
| `demo.sh` | Demo script running the example commands |
| `sample-run.txt` | Saved output of the demo |
| `LICENSE` | MIT License (Copyright © 2026 Abdullah Nahshal Mohammad) |
| `.gitignore` | Python / venv / editor ignores, plus vault files and reports |

## Limitations

- Entropy is an estimate based on character-pool size, not a true
  measurement of how guessable a password is — a long passphrase of
  common words can score high on entropy but still be guessable. The
  crack-time estimate inherits that assumption and assumes a random
  password; real attackers use dictionaries, mangling rules and
  personal data, so a structured password falls far faster than the
  numbers suggest.
- The local common-password list is a small sample (101 entries); a real
  deployment would use a much larger list (e.g. the full rockyou list).
- The HIBP check needs internet access; offline it reports the failure
  and continues with the local checks. A "not found in HIBP" result only
  means the password hasn't appeared in a *known* breach — it is not a
  guarantee the password is safe.
- Batch reports store SHA-256 hashes: hashes of weak passwords are
  crackable, so treat reports as sensitive.
- The vault has no backup or recovery: lose the master password and the
  vault is unrecoverable by design. It stores one vault file with no
  sync; back the file up yourself (it is encrypted, but guard it anyway).
- The vault does not yet support editing an entry's notes in place (use
  `add --force` to replace an entry) or exporting entries.
- The web UI binds to localhost over plain HTTP and receives passwords
  in plaintext; never expose it on a network.
