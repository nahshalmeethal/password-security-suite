#!/usr/bin/env python3
"""
Minimal web UI for the Password Security Suite (optional).

A small Flask app: one form, one result page. Black/white minimal design,
no bright colours. Runs on localhost only (127.0.0.1:5000).

Privacy: the password you type is sent to YOUR OWN machine only, is
checked in memory, and is never stored, logged or sent anywhere else.
The breach check uses the same HIBP k-anonymity as the CLI (only the
first 5 characters of the SHA-1 hash leave the machine).

Flask is optional for the rest of the project -- the CLI and the vault
work without it. Install it with:  pip install flask

Usage:
    python3 app.py
    # then open http://127.0.0.1:5000 in a browser
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from flask import Flask, jsonify, render_template_string, request
except ImportError:  # pragma: no cover
    print(
        "Error: Flask is not installed. The web UI is optional --\n"
        "install it with:  pip install flask\n"
        "The CLI (password_checker.py) and the vault (vault.py) work "
        "without it.",
        file=sys.stderr,
    )
    raise SystemExit(2)

from password_checker import __version__, analyse, generate_passphrase  # noqa: E402

app = Flask(__name__)

# --- Minimal black/white design: white page, black text/borders, ---
# --- black score bar, grey muted text. No bright colours.       ---
PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password Security Suite</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; background: #fff;
         color: #000; margin: 0; padding: 2rem 1rem; }
  main { max-width: 640px; margin: 0 auto; }
  h1 { font-size: 1.4rem; border-bottom: 2px solid #000; padding-bottom: .5rem; }
  h2 { font-size: 1.05rem; margin-top: 1.5rem; }
  p, li, td, th { font-size: .95rem; line-height: 1.5; }
  .muted { color: #555; font-size: .85rem; }
  form { border: 1px solid #000; padding: 1rem; margin-top: 1rem; }
  label { display: block; font-weight: 600; margin-bottom: .4rem; }
  input[type=password], input[type=text] { width: 100%; padding: .6rem;
         border: 1px solid #000; font-size: 1rem; margin-bottom: .8rem; }
  button { background: #000; color: #fff; border: none; padding: .6rem 1.2rem;
         font-size: 1rem; cursor: pointer; }
  button:hover { background: #333; }
  .bar-outer { border: 1px solid #000; height: 1.2rem; width: 100%; }
  .bar-inner { background: #000; height: 100%; }
  table { border-collapse: collapse; width: 100%; margin-top: .5rem; }
  th, td { border: 1px solid #000; padding: .45rem .6rem; text-align: left; }
  th { background: #eee; }
  .verdict { font-size: 1.2rem; font-weight: 700; }
  .breach-bad { border: 2px solid #000; background: #eee; padding: .8rem; }
  .breach-ok { border: 1px solid #000; padding: .8rem; }
  code { background: #eee; padding: 0 .25rem; }
  .row { display: flex; gap: .5rem; flex-wrap: wrap; align-items: center; }
  .row button { flex: 1; white-space: nowrap; }
</style>
</head>
<body>
<main>
  <h1>Password Security Suite</h1>
  <p class="muted">Check a password's strength, crack time and breach status.
  Nothing you type is stored or logged; the breach check sends only the
  first 5 characters of the password's SHA-1 hash (HIBP k-anonymity).</p>

  <form method="post" action="/check">
    <label for="password">Password to check</label>
    <input type="password" id="password" name="password" required
           autocomplete="off" placeholder="Type a password...">
    <label><input type="checkbox" name="breach" checked>
      Check Have I Been Pwned (needs internet)</label>
    <div class="row" style="margin-top:.8rem">
      <button type="submit">Check password</button>
    </div>
  </form>

  <form method="post" action="/generate">
    <label>Need a new one?</label>
    <div class="row">
      <button type="submit" name="kind" value="passphrase">Generate passphrase</button>
      <button type="submit" name="kind" value="password">Generate password</button>
    </div>
  </form>

  {% if result %}
  <h2>Result</h2>
  <p class="verdict">{{ result.analysis.verdict }} &mdash;
     {{ result.analysis.score }}/100</p>
  <div class="bar-outer"><div class="bar-inner"
       style="width: {{ result.analysis.score }}%"></div></div>
  <table>
    <tr><th>Length</th><td>{{ result.analysis.length }} characters</td></tr>
    <tr><th>Entropy</th><td>{{ result.analysis.entropy_bits }} bits
        (pool size: {{ result.analysis.character_pool_size }})</td></tr>
    <tr><th>Crack time (offline, fast hash, 10 billion guesses/sec)</th>
        <td>~{{ result.analysis.crack_time.scenarios["Offline attack, fast hash (10 billion guesses/sec)"].human }}</td></tr>
    <tr><th>Crack time (online, rate-limited)</th>
        <td>~{{ result.analysis.crack_time.scenarios["Online attack (rate-limited login)"].human }}</td></tr>
    <tr><th>Common password</th>
        <td>{% if result.analysis.is_common_password %}Yes &mdash;
            {{ result.analysis.common_match }}{% else %}No{% endif %}</td></tr>
    <tr><th>Weak patterns</th>
        <td>{% if result.analysis.patterns %}{{ result.analysis.patterns | join('; ') }}
            {% else %}None detected{% endif %}</td></tr>
  </table>

  {% if result.breach.checked %}
    {% if result.breach.breach_count %}
    <p class="breach-bad"><strong>Breach found:</strong> this password appeared in
      {{ "{:,}".format(result.breach.breach_count) }} data breaches
      (Have I Been Pwned). Change it immediately.</p>
    {% else %}
    <p class="breach-ok"><strong>No breach found:</strong> this password was not
      found in Have I Been Pwned.</p>
    {% endif %}
  {% else %}
    <p class="breach-ok"><strong>Breach check unavailable:</strong>
      {{ result.breach.error }}</p>
  {% endif %}
  {% endif %}

  {% if generated %}
  <h2>Generated</h2>
  <p><code>{{ generated.text }}</code></p>
  <p class="muted">{{ generated.note }}</p>
  {% endif %}

  <p class="muted" style="margin-top:2rem">CLI:
    <code>python3 password_checker.py --password '...'</code> &middot;
    Vault: <code>python3 vault.py list</code> &middot;
    <a href="/api/health">API health</a></p>
</main>
</body>
</html>
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(PAGE, result=None, generated=None)


@app.route("/check", methods=["POST"])
def check():
    password = request.form.get("password", "")
    if not password:
        return render_template_string(
            PAGE, result=None,
            generated={"text": "", "note": "Error: empty password."}), 400
    check_online = request.form.get("breach") == "on"
    result = analyse(password, check_online=check_online)
    return render_template_string(PAGE, result=result, generated=None)


@app.route("/generate", methods=["POST"])
def generate():
    kind = request.form.get("kind", "passphrase")
    if kind == "password":
        from password_checker import generate_password, score_password, load_common_passwords
        password = generate_password(20)
        analysis = score_password(password, load_common_passwords())
        generated = {
            "text": password,
            "note": f"Random password, {analysis['entropy_bits']} bits, "
                    f"score {analysis['score']}/100. Save it in the vault: "
                    f"`python3 vault.py add --site <site> --username <user>`.",
        }
    else:
        result = generate_passphrase(5)
        generated = {
            "text": result["passphrase"],
            "note": f"{result['words']}-word passphrase, "
                    f"{result['entropy_bits']} bits of entropy.",
        }
    return render_template_string(PAGE, result=None, generated=generated)


@app.route("/api/check", methods=["POST"])
def api_check():
    """JSON API: POST {"password": "...", "breach": true} -> analysis JSON."""
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not password:
        return jsonify({"error": "empty password"}), 400
    result = analyse(password, check_online=bool(data.get("breach", True)))
    return jsonify(result)


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "tool": "password-security-suite",
                    "version": __version__})


if __name__ == "__main__":
    # Localhost only -- never expose this on a network: it receives
    # passwords in plaintext over HTTP.
    app.run(host="127.0.0.1", port=5000, debug=False)
