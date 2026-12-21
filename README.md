# 🔐 Password Security Suite

> A complete password security toolkit — check how strong a password is, see how long it would take to crack, check if it leaked in a breach, generate strong passwords, and keep them in an encrypted vault

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://python.org)
[![Version](https://img.shields.io/badge/Version-v1.3.0-green)](README.md)

---

## 📋 Table of Contents

- [About The Project](#about-the-project)
- [Features](#features)
- [Technology Stack](#technology-stack)
- [Architecture](#architecture)
- [Security Design](#security-design)
- [Installation Guide](#installation-guide)
- [How It Works](#how-it-works)
- [Usage Guide](#usage-guide)
- [API Documentation](#api-documentation)
- [Project Structure](#project-structure)
- [Future Enhancements](#future-enhancements)
- [Changelog](#changelog)

---

## 🎯 About The Project

**Password Security Suite** is a cybersecurity project that answers one simple question — *is this password safe?*

### Project Purpose

This project was built to show:

- **Password strength** — a clear score, not just "weak" or "strong"
- **Crack-time estimates** — how long an attacker would need
- **Breach checking** — has this password leaked before, checked safely
- **Strong password generation** — passphrases and random passwords
- **Safe storage** — an encrypted vault, so passwords are never saved in plain text

### Why Password Security Suite?

Weak passwords are still the easiest way into an account. This tool gives you:

- ✅ **A clear score (0–100)** — easy to understand at a glance
- ✅ **Real crack-time numbers** — at 3 different attacker speeds
- ✅ **Private breach checks** — your password never leaves your machine
- ✅ **An encrypted vault** — AES-256-GCM, the same standard used by FileVault
- ✅ **A simple web UI** — check a password in your browser, localhost only

---

## ✨ Features

### Core Security Features

- 🔒 **Strength Score (0–100)** — length, character mix, entropy, minus penalties for weak patterns
- ⏱️ **Crack-Time Estimate** — online, offline fast hash, and offline slow hash (bcrypt)
- 🔍 **Pattern Detection** — repeats, sequences, keyboard walks, leet-speak, trailing years
- 🛡️ **Breach Check (HIBP)** — via k-anonymity, only 5 hash characters are sent
- 📦 **Batch Check** — check a whole file of passwords at once, report has hashes only

### Password Generation

- 🎲 **Passphrase Generator** — Diceware-style, 4–6 words from a 1024-word list
- 🔑 **Random Password Generator** — `secrets`-based, mixed character classes

### Encrypted Vault

- 🗝️ **AES-256-GCM Vault** — PBKDF2-HMAC-SHA256, 600,000 iterations
- 📝 **Add / Get / List / Delete** — list never shows passwords
- ✏️ **Edit Notes** — `vault.py edit-notes` replaces an entry's notes in place; the password and its age (for the audit) stay unchanged
- 🔄 **Change Master Password** — re-encrypts with a fresh salt and nonce
- 🔎 **Vault Audit** — flags weak, reused and old (>90 days) passwords; report has hash prefixes only, never passwords

### Web UI

- 🎨 **Minimal Black & White UI** — clean and simple
- 🌐 **Localhost Only** — runs on `127.0.0.1`, never exposed to a network

---

## 🛠️ Technology Stack

### Core

- **Python 3.10+** — the whole toolkit, standard library first
- **cryptography** — AES-256-GCM vault encryption
- **requests** — optional, breach check (stdlib `urllib` is the fallback)

### Web UI

- **Flask** — minimal web UI + JSON API, optional

### Security

- **AES-256-GCM** — authenticated encryption for the vault
- **PBKDF2-HMAC-SHA256** — key derivation, 600,000 iterations
- **SHA-1 k-anonymity** — breach check without sending your password

---

## 🏗️ Architecture

```
┌────────────────────────────────────────────────┐
│              YOUR MACHINE                      │
│  ┌──────────────────────────────────────────┐  │
│  │    password_checker.py (CLI + core)      │  │
│  │  • Scoring • Entropy • Crack time        │  │
│  │  • Patterns • HIBP • Generators • Batch  │  │
│  └──────────────────────────────────────────┘  │
│                    ↕                            │
│  ┌──────────────────────────────────────────┐  │
│  │    vault.py (encrypted vault)            │  │
│  │  • AES-256-GCM • PBKDF2 • Master key     │  │
│  └──────────────────────────────────────────┘  │
│                    ↕                            │
│  ┌──────────────────────────────────────────┐  │
│  │    app.py (Flask web UI, optional)       │  │
│  │  • Localhost form • JSON API             │  │
│  └──────────────────────────────────────────┘  │
└────────────────────────────────────────────────┘
```

---

## 🔐 Security Design

### How Scoring Works

```
Password
    ↓
Length (up to 30) + Character variety (up to 40)
    + Entropy bonus (up to 20)
    − Penalties for weak patterns and common passwords
    ↓
Score 0–100 + Verdict (Very Weak → Strong)
```

### How The Breach Check Stays Private

```
Your password
    ↓
SHA-1 hash, made locally
    ↓
Only the first 5 characters are sent to HIBP
    ↓
Matching suffixes are checked locally
```

Your full password and full hash **never leave your machine**.

### Security Properties

✅ **Confidentiality** — vault is AES-256-GCM encrypted
✅ **Integrity** — GCM mode gives an authentication tag
✅ **Privacy** — breach check sends only 5 hash characters
✅ **No storage** — the checker never saves a password, batch reports store hashes only

### Threat Model

**Protected Against:**

- Weak and common passwords
- Passwords already leaked in a breach
- Guessing by pattern (sequences, keyboard walks, leet-speak)
- Vault theft — the file is encrypted, the master password is never stored

**Not Protected Against:**

- Keyloggers on your device
- A forgotten vault master password (it cannot be recovered, by design)
- A weak password that has not leaked yet — "not found in HIBP" is not a guarantee it is safe

---

## 📥 Installation Guide

### Prerequisites

- **Python 3.10+**
- **Git**

### Step 1: Clone Repository

```bash
git clone https://github.com/nahshalmeethal/password-security-suite.git
cd password-security-suite
```

### Step 2: Set Up

```bash
# Create virtual environment
python3 -m venv .venv

# Activate it
# Windows: .venv\Scripts\activate
# Linux/Mac: source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

- `requests` is optional (stdlib fallback for the breach check)
- `cryptography` is needed only for the vault
- `flask` is needed only for the web UI

> If `vault.py` exits with "the 'cryptography' library is required
> for the vault", the dependencies are not installed in the Python
> you are running — activate the venv and re-run
> `pip install -r requirements.txt` (on Debian/Ubuntu system
> Python, `pip install --break-system-packages -r requirements.txt`
> is needed instead). The vault has no stdlib fallback on purpose.

### Step 3: Verify Installation

```bash
python3 password_checker.py --password 'MyPass123!' --no-breach
```

You should see a strength score, entropy, and crack-time estimate.

---

## ⚙️ How It Works

### 1. Check A Password

```
You enter a password → Score it → Check patterns
→ Check local common-password list → Check HIBP (optional)
→ Show score, entropy, crack time, and tips
```

### 2. Generate A Password

```
Passphrase: pick 4–6 random words from a 1024-word list
Random password: secrets-based, mixed character classes
```

### 3. Use The Vault

```
Master password → PBKDF2 (600,000 iterations) → 256-bit key
→ AES-256-GCM encrypts each entry → Saved to vault.enc (mode 0600)
```

---

## 📖 Usage Guide

### Check One Password

```bash
# Interactive prompt (input hidden)
python3 password_checker.py

# Check a password directly
python3 password_checker.py --password 'MyPass123!'

# Skip the online breach check (fully offline)
python3 password_checker.py --password 'MyPass123!' --no-breach

# Machine-readable output
python3 password_checker.py --password 'MyPass123!' --json
```

Exit code: `0` = strong and not breached, `1` = weak (score < 40) or breached, `2` = usage error.

### Generate A Passphrase Or Password

```bash
# 5-word diceware passphrase (~50 bits of entropy)
python3 password_checker.py --generate-passphrase

# 4 or 6 words, custom separator
python3 password_checker.py --generate-passphrase --words 6
python3 password_checker.py --generate-passphrase --words 4 --separator '_'

# Random 20-character password
python3 password_checker.py --generate-password
python3 password_checker.py --generate-password --length 32 --no-symbols
```

### Batch-Check A File

```bash
# One password per line; prints a table and writes batch-report.json
python3 password_checker.py --batch sample-passwords.txt --no-breach
```

> **Warning:** the input file contains plaintext passwords. Delete it securely when done (`shred -u <file>`), never commit it, and never share the report — its SHA-256 hashes of weak passwords can be cracked.

### Encrypted Vault

```bash
# Create a vault (asks for a new master password, twice)
python3 vault.py init

# Add an entry — generates a strong password if you omit --password
python3 vault.py add --site example.com --username alice

# Show one entry (asks for the master password)
python3 vault.py get --site example.com

# List sites + usernames only — passwords are never shown
python3 vault.py list

# Edit an entry's notes (password + its age unchanged)
python3 vault.py edit-notes --site example.com --notes '2FA on'

# Delete (asks for confirmation unless --yes)
python3 vault.py delete --site example.com --yes

# Change the master password (re-encrypts with a fresh salt + nonce)
python3 vault.py change-master

# Audit stored passwords — weak (score < 60), reused on more than
# one site, or not changed for 90+ days. Exit code 1 if anything
# needs changing, 0 if everything is clean. Passwords are never shown.
python3 vault.py audit
python3 vault.py audit --json --report audit-report.json
```

⚠️ **Important**: if you forget the master password, the vault cannot be recovered.

### Web UI

```bash
pip install flask
python3 app.py
# open http://127.0.0.1:5000
```

Minimal black/white page: a form to check one password, plus passphrase/password generation.

### Demo

Run the included demo, or see a saved run:

```bash
bash demo.sh
```

See [`sample-run.txt`](sample-run.txt) for a saved demo run.

---

## 📚 API Documentation

### Base URL

```
http://127.0.0.1:5000
```

### Endpoints

**Check A Password**

```http
POST /api/check
Content-Type: application/json

{"password": "password123", "breach": false}
```

**Health Check**

```http
GET /api/health
```

### Example

```bash
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"password":"password123","breach":false}' \
  http://127.0.0.1:5000/api/check
```

---

## 📁 Project Structure

```
password-security-suite/
├── password_checker.py   # CLI + core: scoring, entropy, crack time,
│                         # patterns, HIBP k-anonymity, generators, batch
├── vault.py              # Encrypted vault CLI (AES-256-GCM + PBKDF2, audit)
├── smoke_test.py         # Smoke tests: checker, generators, batch, vault audit
├── app.py                # Optional Flask web UI (localhost) + JSON API
├── top-passwords.txt     # 101 common passwords (local check)
├── wordlist.txt          # 1024-word diceware list (10 bits per word)
├── sample-passwords.txt  # Demo passwords for --batch (fake examples only)
├── requirements.txt      # requests, cryptography, flask
├── demo.sh               # Demo script running the example commands
├── sample-run.txt        # Saved output of the demo
├── LICENSE               # MIT License
└── .gitignore            # Ignores vault files, reports, venv, caches
```

---

## 🚀 Future Enhancements

- [ ] Larger common-password list (full rockyou list)
- [ ] Password history check in the vault
- [ ] Export / import vault entries
- [x] Edit an entry's notes in place — done in v1.3.0: `vault.py edit-notes`
- [x] Password expiry reminders — done in v1.2.0: `vault.py audit` flags entries not changed for 90+ days
- [ ] Desktop / mobile app
- [ ] Rust version of the checker for speed

---

## 📄 License

MIT License — see LICENSE file

---

## 👨‍💻 Author

**Nahshal Meethal**
GitHub: [@nahshalmeethal](https://github.com/nahshalmeethal)
Instagram: [@_nahshalmeethal](https://instagram.com/_nahshalmeethal)

---

## ⚠️ Disclaimer

This is an educational project. While it uses industry-standard encryption and the HIBP k-anonymity model, it has not undergone a professional security audit. For production use, conduct thorough security reviews.

---

## 📝 Changelog

### v1.3.0 — 2026-12-21

- **Edit notes in place** — new `vault.py edit-notes --site <site> [--username <user>] --notes '<text>'` command replaces an entry's notes without re-adding it. The password is untouched and `updated_utc` (password age, used by the audit's old-password flag) is deliberately not reset; a separate `notes_updated_utc` is recorded. Ambiguous site matches ask for `--username`, same as `get`.
- **Smoke tests** — 12/12 (new edit-notes test: notes change, password kept, missing entry errors). Run with the project venv: `.venv/bin/python smoke_test.py`.
- Daily check before the change: v1.2.0 smoke tests 11/11 clean, no errors found.

### v1.2.0 — 2026-12-07

- **Vault audit** — new `vault.py audit` command: scores every stored password and flags weak (score < 60), reused (same password on more than one site) and old (not changed for 90+ days) entries. Table or `--json` report; the report carries SHA-256 hash prefixes, scores and verdicts only — passwords are never shown or stored in it. Exit code 1 if anything needs changing, 0 if everything is clean.
- **Version in code** — `__version__ = "1.2.0"` in the checker, `--version` flag on the CLI, and the version in the web UI health endpoint (`GET /api/health`).
- **Smoke tests** — new `smoke_test.py`: checker scoring, generators, batch reports (hashes only), vault audit end-to-end (weak/reused/clean/old), and the web UI health endpoint. Run with `python3 smoke_test.py`.
- No errors found in the v1.1.0 code during the check — checker, generators, batch and vault all passed clean before the new feature was added.

### v1.1.0 — 2026-12-07

- README rewritten in the FileVault format — easier to read, same content, same features.
- No code changes in this release.

### v1.0.0 — 2026-12-07

- Initial release.
- Password strength scoring (0–100), entropy and crack-time estimates.
- Pattern detection: repeats, sequences, keyboard walks, leet-speak, trailing years.
- Local common-password check (101 entries) and HIBP breach check via k-anonymity.
- Diceware-style passphrase generator and random password generator.
- Batch checking with JSON reports (hashes only, no passwords).
- Encrypted vault: AES-256-GCM, PBKDF2-HMAC-SHA256 (600,000 iterations).
- Minimal Flask web UI (localhost only) + JSON API.

---

**Built with ❤️ for Cybersecurity Education**
