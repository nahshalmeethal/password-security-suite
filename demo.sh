#!/usr/bin/env bash
# Demo for the Password Security Suite.
# Runs the example commands: checker, crack time, patterns, generators,
# batch, JSON report, online breach check, vault and web UI.
# Note: demo passwords are examples only -- never use them as real passwords.
#
# Uses $PY as the Python interpreter (default: python3). After
# `pip install -r requirements.txt`, plain `python3` has everything.
set -u
cd "$(dirname "$0")"
PY="${PY:-python3}"

has_module() { "$PY" -c "import $1" 2>/dev/null; }

echo "=== 1. Weak password, offline (score, entropy, crack time) ==="
$PY password_checker.py --password 'password123' --no-breach; echo "exit code: $?"
echo
echo "=== 2. Strong password, offline ==="
$PY password_checker.py --password 'Tr0ub4dor&3-Xk9#qZ!m' --no-breach; echo "exit code: $?"
echo
echo "=== 3. Keyboard walk + leet-speak detection ==="
$PY password_checker.py --password 'qwerty123' --no-breach; echo "exit code: $?"
$PY password_checker.py --password 'P4ssw0rd!' --no-breach; echo "exit code: $?"
echo
echo "=== 4. Passphrase + random password generators ==="
$PY password_checker.py --generate-passphrase --words 5
$PY password_checker.py --generate-passphrase --words 4
$PY password_checker.py --generate-password --length 20
echo
echo "=== 5. Batch check from a file (table + JSON report) ==="
$PY password_checker.py --batch sample-passwords.txt --no-breach --report batch-report.json; echo "exit code: $?"
rm -f batch-report.json
echo
echo "=== 6. JSON output + JSON report file ==="
$PY password_checker.py --password 'password123' --no-breach --json --report /tmp/demo-report.json; echo "exit code: $?"
rm -f /tmp/demo-report.json
echo
echo "=== 7. Weak password, WITH online breach check (needs internet) ==="
$PY password_checker.py --password 'password123'; echo "exit code: $?"
echo
echo "=== 8. Encrypted vault (AES-256-GCM) ==="
if has_module cryptography; then
  export PSS_VAULT_MASTER='DemoMaster123!'
  VAULT=/tmp/demo-vault.enc
  rm -f "$VAULT"
  $PY vault.py --vault "$VAULT" init
  $PY vault.py --vault "$VAULT" add --site demo.example.com --username demo-user --password 'DemoPass123!'
  $PY vault.py --vault "$VAULT" add --site demo2.example.com --username demo-user
  $PY vault.py --vault "$VAULT" list
  $PY vault.py --vault "$VAULT" get --site demo.example.com
  echo "--- vault audit (weak / reused / old) ---"
  $PY vault.py --vault "$VAULT" audit; echo "exit code: $?"
  $PY vault.py --vault "$VAULT" delete --site demo2.example.com --yes
  echo "--- wrong master password ---"
  PSS_VAULT_MASTER='WrongPassword999' $PY vault.py --vault "$VAULT" list; echo "exit code: $?"
  rm -f "$VAULT"
  unset PSS_VAULT_MASTER
else
  echo "Skipped: 'cryptography' is not installed for $PY."
  echo "Run: pip install -r requirements.txt"
fi
echo
echo "=== 9. Web UI smoke test (Flask, localhost only) ==="
if has_module flask; then
  $PY app.py >/tmp/demo-flask.log 2>&1 &
  FLASK_PID=$!
  sleep 2
  echo "--- GET / ---"
  curl -s http://127.0.0.1:5000/ | grep -o '<title>[^<]*</title>'
  echo "--- GET /api/health ---"
  curl -s http://127.0.0.1:5000/api/health; echo
  echo "--- POST /api/check ---"
  curl -s -X POST -H 'Content-Type: application/json' \
    -d '{"password":"password123","breach":false}' \
    http://127.0.0.1:5000/api/check | head -c 300; echo
  kill $FLASK_PID 2>/dev/null
  rm -f /tmp/demo-flask.log
else
  echo "Skipped: Flask is not installed for $PY."
  echo "Run: pip install flask   (optional -- the CLI and vault work without it)"
fi
