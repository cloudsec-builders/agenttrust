"""Version 1 (0.1.0) behaviour, kept for backwards compatibility."""

import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agenttrust import PolicyError, decide, parse_time  # noqa: E402

MANDATE = {
    "version": 1,
    "mandate_id": "m1",
    "agent_id": "agent-1",
    "expires_at": "2030-01-01T00:00:00Z",
    "rules": [
        {"action": "read", "resource": "repo/a", "effect": "allow"},
        {"action": "delete", "resource": "repo/a", "effect": "deny"},
    ],
}
NOW = dt.datetime(2027, 1, 1, tzinfo=dt.UTC)


class AgentTrustTests(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(decide(MANDATE, "agent-1", "read", "repo/a", NOW)["decision"], "allow")

    def test_default_deny(self):
        self.assertEqual(decide(MANDATE, "agent-1", "read", "repo/b", NOW)["reason"], "default_deny")

    def test_wrong_agent(self):
        self.assertEqual(decide(MANDATE, "someone-else", "read", "repo/a", NOW)["reason"], "agent_mismatch")

    def test_expired(self):
        self.assertEqual(
            decide(MANDATE, "agent-1", "read", "repo/a", dt.datetime(2030, 1, 1, tzinfo=dt.UTC))["reason"], "expired"
        )

    def test_deny_overrides(self):
        m = json.loads(json.dumps(MANDATE))
        m["rules"].append({"action": "read", "resource": "repo/a", "effect": "deny"})
        self.assertEqual(decide(m, "agent-1", "read", "repo/a", NOW)["reason"], "explicit_deny")

    def test_wildcard_rejected(self):
        m = json.loads(json.dumps(MANDATE))
        m["rules"][0]["resource"] = "*"
        with self.assertRaises(PolicyError):
            decide(m, "agent-1", "read", "repo/a", NOW)

    def test_naive_timestamp_rejected(self):
        with self.assertRaises(PolicyError):
            parse_time("2030-01-01T00:00:00")

    def test_cli_writes_local_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mandate = root / "mandate.json"
            audit = root / "audit.jsonl"
            mandate.write_text(json.dumps(MANDATE))
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "agenttrust",
                    "check",
                    "--mandate",
                    str(mandate),
                    "--agent",
                    "agent-1",
                    "--action",
                    "read",
                    "--resource",
                    "repo/a",
                    "--audit",
                    str(audit),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(audit.read_text())["decision"], "allow")

    def test_cli_v1_deny_exit_code_and_example(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        base = [
            sys.executable,
            "-m",
            "agenttrust",
            "check",
            "--mandate",
            str(ROOT / "examples" / "development-mandate.json"),
            "--agent",
            "my-coding-agent",
        ]
        ok = subprocess.run(
            [*base, "--action", "github.pr.create", "--resource", "cloudsec-builders/demo"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        denied = subprocess.run(
            [
                *base,
                "--action",
                "aws.ec2.terminate",
                "--resource",
                "arn:aws:ec2:eu-west-1:111122223333:instance/i-example",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(denied.returncode, 3)
        broken = subprocess.run(
            [*base[:5], "/nonexistent.json", "--agent", "x", "--action", "a", "--resource", "r"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(broken.returncode, 2)


if __name__ == "__main__":
    unittest.main()
