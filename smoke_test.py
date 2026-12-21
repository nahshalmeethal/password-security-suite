#!/usr/bin/env python3
"""Smoke tests for the Password Security Suite (v1.3.0).

Run from the project directory:

    python3 smoke_test.py

Uses only a temporary directory (tempfile) and a throwaway vault
(master password via PSS_VAULT_MASTER, test-only). Nothing is written
to the real project directory except the test's own temp files, which
are deleted afterwards. No network is used: breach checks are skipped
(--no-breach) and the Flask check uses the test client, not a server.

Covers: checker scoring, passphrase/password generation, batch
reports (hashes only, never passwords), vault init/add/get/list, and
the v1.2.0 vault audit (weak / reused / old detection, clean exit
codes, JSON report with hash prefixes only).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from password_checker import (  # noqa: E402
    __version__,
    batch_check,
    generate_passphrase,
    generate_password,
    load_common_passwords,
    score_password,
)

STRONG = "Tr7$kQ9!zXw2@vLp8"
WEAK = "password123"
# Shared password for the reuse test: strong on its own (scores ~85),
# so only the "reused" flag fires for it, not "weak".
SHARED = "Shared9$kQ2!zXw7"


def run_cli(args: list[str], env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, *args],
        cwd=HERE,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestChecker(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, "1.3.0")
        proc = run_cli(["password_checker.py", "--version"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1.3.0", proc.stdout)

    def test_strong_password_scores_high(self):
        analysis = score_password(STRONG, load_common_passwords())
        self.assertGreaterEqual(analysis["score"], 80)
        self.assertEqual(analysis["verdict"], "Strong")

    def test_weak_common_password_scores_low(self):
        analysis = score_password(WEAK, load_common_passwords())
        self.assertLess(analysis["score"], 40)
        self.assertTrue(analysis["is_common_password"])

    def test_passphrase_generator(self):
        result = generate_passphrase(5)
        self.assertEqual(len(result["passphrase"].split("-")), 5)
        self.assertGreaterEqual(result["entropy_bits"], 45)

    def test_random_password_generator(self):
        password = generate_password(20)
        self.assertEqual(len(password), 20)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))

    def test_batch_report_never_contains_passwords(self):
        report = batch_check([WEAK, STRONG], check_online=False)
        dumped = json.dumps(report)
        self.assertNotIn(WEAK, dumped)
        self.assertNotIn(STRONG, dumped)
        self.assertEqual(report["summary"]["total"], 2)


class TestVaultAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_path = Path(self.tmp.name) / "test.enc"
        self.env = {"PSS_VAULT_MASTER": "TestMaster123!"}

    def tearDown(self):
        self.tmp.cleanup()

    def _vault(self, *args: str) -> subprocess.CompletedProcess:
        return run_cli(
            ["vault.py", "--vault", str(self.vault_path), *args],
            env_extra=self.env,
        )

    def _build_vault(self):
        self.assertEqual(self._vault("init").returncode, 0)
        self.assertEqual(
            self._vault("add", "--site", "strong.example.com",
                        "--username", "alice", "--password", STRONG).returncode,
            0)
        self.assertEqual(
            self._vault("add", "--site", "weak.example.com",
                        "--username", "bob", "--password", WEAK).returncode,
            0)
        # Same password on two sites -> reused.
        self.assertEqual(
            self._vault("add", "--site", "site-a.example.com",
                        "--username", "carol", "--password", SHARED).returncode,
            0)
        self.assertEqual(
            self._vault("add", "--site", "site-b.example.com",
                        "--username", "carol", "--password", SHARED).returncode,
            0)

    def test_audit_flags_weak_and_reused(self):
        self._build_vault()
        report_path = Path(self.tmp.name) / "audit.json"
        proc = self._vault("audit", "--json", "--report", str(report_path))
        # Audit finds problems -> exit code 1.
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        summary = report["summary"]
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["weak"], 1)
        self.assertEqual(summary["reused_entries"], 2)
        self.assertEqual(summary["reused_groups"], 1)
        self.assertEqual(summary["clean"], 1)
        # Report contains hash prefixes only -- never the passwords.
        dumped = report_path.read_text(encoding="utf-8")
        self.assertNotIn(WEAK, dumped)
        self.assertNotIn(STRONG, dumped)
        self.assertNotIn(SHARED, dumped)
        self.assertIn("sha256_prefix", dumped)

    def test_audit_clean_vault_exits_zero(self):
        self.assertEqual(self._vault("init").returncode, 0)
        self.assertEqual(
            self._vault("add", "--site", "ok.example.com",
                        "--username", "alice", "--password", STRONG).returncode,
            0)
        proc = self._vault("audit")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Clean: 1", proc.stdout)

    def test_audit_table_shows_flags_without_passwords(self):
        self._build_vault()
        proc = self._vault("audit")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("weak", proc.stdout)
        self.assertIn("reused", proc.stdout)
        self.assertNotIn(WEAK, proc.stdout)
        self.assertNotIn(SHARED, proc.stdout)

    def test_audit_flags_old_entries(self):
        # Direct unit check: an entry not changed in 100 days is "old".
        from vault import audit_entries
        old_date = (
            datetime.now(timezone.utc) - timedelta(days=100)
        ).isoformat(timespec="seconds")
        entries = [{
            "site": "old.example.com",
            "username": "alice",
            "password": STRONG,
            "notes": "",
            "created_utc": old_date,
            "updated_utc": old_date,
        }]
        report = audit_entries(entries)
        self.assertEqual(report["entries"][0]["flags"], ["old"])
        self.assertEqual(report["summary"]["old"], 1)

    def test_edit_notes_keeps_password_and_age(self):
        self.assertEqual(self._vault("init").returncode, 0)
        self.assertEqual(
            self._vault("add", "--site", "ok.example.com",
                        "--username", "alice", "--password", STRONG,
                        "--notes", "old note").returncode, 0)
        proc = self._vault("edit-notes", "--site", "ok.example.com",
                           "--notes", "2FA on")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("password and its age unchanged", proc.stdout)
        got = self._vault("get", "--site", "ok.example.com")
        self.assertIn("2FA on", got.stdout)
        self.assertNotIn("old note", got.stdout)
        self.assertIn(STRONG, got.stdout)
        missing = self._vault("edit-notes", "--site", "nope.example.com",
                              "--notes", "x")
        self.assertEqual(missing.returncode, 2)


class TestWebUI(unittest.TestCase):
    def test_health_reports_version(self):
        try:
            import flask  # noqa: F401
        except ImportError:
            self.skipTest("flask not installed")
        import app as webapp
        client = webapp.app.test_client()
        resp = client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["version"], "1.3.0")
        resp = client.post("/api/check", json={"password": WEAK, "breach": False})
        self.assertEqual(resp.status_code, 200)
        self.assertLess(resp.get_json()["analysis"]["score"], 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)
