from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from appsec_starter import __main__ as cli

ROOT = Path(__file__).resolve().parent.parent
SESSION = "session-secret-" + "s" * 40
CSRF = "csrf-secret-" + "c" * 40


def run_check(env):
    code, text = cli.check_config(env)
    return (code, text, "") if code == 0 else (code, "", text)


class CheckConfigTests(unittest.TestCase):
    def test_development_succeeds_with_generated_ephemeral_secrets(self):
        code, out, err = run_check({})
        self.assertEqual(0, code)
        self.assertEqual("", err)
        snapshot = json.loads(out)
        self.assertEqual("development", snapshot["environment"])
        self.assertEqual(["APPSEC_SESSION_SECRET", "APPSEC_CSRF_SECRET"], snapshot["ephemeralVariables"])

    def test_production_with_secrets_prints_snapshot_without_secret_values(self):
        env = {"APPSEC_ENV": "production", "APPSEC_SESSION_SECRET": SESSION, "APPSEC_CSRF_SECRET": CSRF}
        code, out, err = run_check(env)
        self.assertEqual(0, code)
        self.assertNotIn(SESSION, out + err)
        self.assertNotIn(CSRF, out + err)
        snapshot = json.loads(out)
        self.assertEqual("production", snapshot["environment"])
        self.assertEqual([], snapshot["ephemeralVariables"])
        self.assertFalse(any("secret" in key.lower() and key != "ephemeralVariables" for key in snapshot))

    def test_missing_production_secret_exits_nonzero(self):
        for env in (
            {"APPSEC_ENV": "production"},
            {"APPSEC_ENV": "production", "APPSEC_SESSION_SECRET": SESSION},
            {"APPSEC_ENV": "production", "APPSEC_CSRF_SECRET": CSRF},
        ):
            with self.subTest(env=sorted(env)):
                code, out, err = run_check(env)
                self.assertEqual(1, code)
                self.assertEqual("", out)
                self.assertIn("is required in production", err)
                self.assertNotIn(SESSION, err)
                self.assertNotIn(CSRF, err)

    def test_bad_number_is_named_without_echoing_it(self):
        for name in ("APPSEC_MAX_BODY_BYTES", "APPSEC_SESSION_TTL_SECONDS"):
            with self.subTest(name=name):
                code, out, err = run_check({name: "misplaced-secret-value"})
                self.assertEqual(1, code)
                self.assertEqual("", out)
                self.assertIn(name + " must be an integer", err)
                self.assertNotIn("misplaced-secret-value", err)

    def test_short_secret_rejected_without_echoing_it(self):
        short = "short-but-secret-value"
        env = {"APPSEC_ENV": "production", "APPSEC_SESSION_SECRET": short, "APPSEC_CSRF_SECRET": CSRF}
        code, out, err = run_check(env)
        self.assertEqual(1, code)
        self.assertNotIn(short, out + err)
        self.assertNotIn(CSRF, out + err)

    def test_flag_is_parsed_and_never_starts_a_server(self):
        with mock.patch.object(cli, "make_demo_server") as demo, mock.patch.object(cli, "make_http_server") as http, \
                mock.patch.object(cli, "check_config", return_value=(0, "{}\n")) as check:
            with mock.patch("builtins.print") as printed:
                self.assertEqual(0, cli.main(["--check-config"]))
        printed.assert_called_once_with("{}\n", end="")
        check.assert_called_once_with()
        demo.assert_not_called()
        http.assert_not_called()

    def test_module_entry_point_end_to_end(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), APPSEC_ENV="production",
                   APPSEC_SESSION_SECRET=SESSION, APPSEC_CSRF_SECRET=CSRF)
        result = subprocess.run([sys.executable, "-m", "appsec_starter", "--check-config"],
                                capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn(SESSION, result.stdout + result.stderr)
        self.assertEqual("production", json.loads(result.stdout)["environment"])

        env.pop("APPSEC_CSRF_SECRET")
        result = subprocess.run([sys.executable, "-m", "appsec_starter", "--check-config"],
                                capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(1, result.returncode)
        self.assertNotIn(SESSION, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
