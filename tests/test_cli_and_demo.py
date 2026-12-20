"""CLI workflow and the end-to-end demo."""

import json

from agenttrust.config import Home
from agenttrust.integrations.clients import serve_argv
from agenttrust.mcp.client import StdioMcpClient, is_denied, result_text
from conftest import cli, subprocess_env


def test_full_cli_workflow(tmp_path):
    home = Home(tmp_path / "h")
    out = cli("init", "--principal", "local:ci", home=home, check=True)
    assert "AgentTrust home ready" in out.stdout
    assert "already initialized" in cli("init", home=home, check=True).stdout

    policy = tmp_path / "policy.json"
    policy.write_text(cli("policy", "example", "--agent", "ci-agent", home=home, check=True).stdout)
    assert "valid" in cli("policy", "validate", policy, home=home, check=True).stdout

    cli(
        "server",
        "add",
        "demo-fs",
        "--",
        "python3",
        "-m",
        "agenttrust.demo.fs_server",
        "--root",
        tmp_path,
        home=home,
        check=True,
    )
    assert "demo-fs" in cli("server", "list", home=home, check=True).stdout

    issued = json.loads(cli("mandate", "issue", policy, "--ttl", "15m", "--json", home=home, check=True).stdout)
    mid = issued["mandate_id"]
    assert issued["issuer"] == "local:ci" and issued["signature"]["alg"] == "Ed25519"

    listing = cli("mandate", "list", home=home, check=True).stdout
    assert mid in listing and "active" in listing
    inspect = cli("mandate", "inspect", mid, home=home, check=True).stdout
    assert "signature   valid" in inspect and "ALLOW write_file" in inspect

    base = ["check", "--mandate", mid, "--agent", "ci-agent", "--server", "demo-fs"]
    allow = cli(*base, "--tool", "read_file", "--arguments", '{"path":"README.md"}', home=home)
    assert allow.returncode == 0, allow.stderr
    assert json.loads(allow.stdout)["decision"] == "allow"
    deny = cli(*base, "--tool", "delete_directory", "--arguments", '{"path":"src"}', home=home)
    assert deny.returncode == 3 and json.loads(deny.stdout)["reason"] == "explicit_deny"
    wrong_agent = cli(
        "check",
        "--mandate",
        mid,
        "--agent",
        "x",
        "--server",
        "demo-fs",
        "--tool",
        "read_file",
        "--arguments",
        '{"path":"README.md"}',
        home=home,
    )
    assert wrong_agent.returncode == 3
    invalid = cli(*base, "--tool", "read_file", "--arguments", '{"path": "a", "path": "b"}', home=home)
    assert invalid.returncode == 2

    assert "Revoked" in cli("revoke", mid, "--reason", "done", home=home, check=True).stdout
    revoked = cli(*base, "--tool", "read_file", "--arguments", '{"path":"README.md"}', home=home)
    assert revoked.returncode == 3 and json.loads(revoked.stdout)["reason"] == "revoked"

    log = cli("log", "-n", "50", home=home, check=True).stdout
    assert "ALLOW read_file" in log and "DENY  delete_directory" in log and "mandate_revoked" in log
    denies = cli("log", "--decision", "deny", "--json", home=home, check=True).stdout.splitlines()
    assert all(json.loads(line)["decision"] == "deny" for line in denies)
    assert "OK:" in cli("log", "verify", home=home, check=True).stdout

    doctor = cli("doctor", home=home)
    assert "[FAIL]" not in doctor.stdout, doctor.stdout
    assert "no active mandate" in doctor.stdout

    cc = cli(
        "mcp-config", "--client", "claude-code", "--server", "demo-fs", "--agent", "ci-agent", home=home, check=True
    ).stdout
    assert "claude mcp add --transport stdio --scope local agenttrust --" in cc
    assert '"mcpServers"' in cc and '"denyRead"' in cc
    codex = cli(
        "mcp-config", "--client", "codex", "--server", "demo-fs", "--agent", "ci-agent", home=home, check=True
    ).stdout
    assert "codex mcp add agenttrust --" in codex and "[mcp_servers.agenttrust]" in codex


def test_doctor_reports_uninitialized_and_broken_state(tmp_path):
    home = Home(tmp_path / "h")
    assert cli("doctor", home=home).returncode == 1
    cli("init", home=home, check=True)
    home.revocations_path.write_text("{")
    out = cli("doctor", home=home)
    assert out.returncode == 1 and "revocation" in out.stdout


def test_demo_setup_suggests_a_visible_refusal(tmp_path):
    home = Home(tmp_path / "h")
    out = cli("demo", "setup", "--workspace", tmp_path / "ws", home=home, check=True).stdout
    assert "then try to change src/app.py" in out
    with StdioMcpClient(serve_argv(home, "demo-fs", "claude-code"), env=subprocess_env()) as c:
        c.initialize()
        assert "write_file" in {t["name"] for t in c.list_tools()}  # the agent can try it
        r = c.call_tool("write_file", {"path": "src/app.py", "content": "x"})
        assert is_denied(r) and "AgentTrust denied this tool call" in result_text(r)


def test_doctor_states_same_user_mode(tmp_path):
    home = Home(tmp_path / "h")
    cli("init", home=home, check=True)
    out = cli("doctor", home=home, check=True).stdout
    assert "[WARN] security mode: same OS user (serve)" in out and "Healthy." in out


def test_doctor_on_broker_homes(tmp_path):
    home = Home(tmp_path / "h")
    cli("init", "--no-issuer-key", home=home, check=True)
    grants = home.root / "broker.toml"
    owner = home.root.stat().st_uid

    # Tools host home: key-less, never has a broker.toml.
    out = cli("doctor", home=home, check=True).stdout
    assert "[OK  ] security mode: broker" in out and "[WARN] no broker.toml" in out

    def mapped(uid):
        grants.write_text(f'[[clients]]\nuid = {uid}\nagent = "a"\nservers = ["s"]\n')
        return cli("doctor", home=home)

    ok = mapped(owner + 1)
    assert ok.returncode == 0 and "1 agent mapping(s)" in ok.stdout, ok.stdout
    for uid in {owner, 0}:
        bad = mapped(uid)
        assert bad.returncode == 1 and f"[FAIL] agent 'a' is mapped to uid {uid}" in bad.stdout, bad.stdout

    for broken in ("[[clients", "[clients]\nuid = 1\n", "[[clients]]\nuid = 1\n"):
        grants.write_text(broken)
        out = cli("doctor", home=home)
        assert out.returncode == 1 and "broker.toml" in out.stdout and "Traceback" not in out.stderr, out.stderr


def test_doctor_fails_on_an_issuer_key_in_a_broker_home(tmp_path):
    home = Home(tmp_path / "h")
    cli("init", home=home, check=True)
    (home.root / "no_issuer_key").touch()
    out = cli("doctor", home=home)
    assert out.returncode == 1 and "[FAIL] security mode: broker, but" in out.stdout


def test_issue_rejects_bad_policy_and_ttl(tmp_path):
    home = Home(tmp_path / "h")
    cli("init", home=home, check=True)
    policy = tmp_path / "p.json"
    policy.write_text(
        json.dumps(
            {"subject": {"agent": "a"}, "server": "s", "purpose": "p", "rules": [{"effect": "allow", "tool": "t*"}]}
        )
    )
    assert cli("mandate", "issue", policy, home=home).returncode == 1
    policy.write_text(
        json.dumps(
            {"subject": {"agent": "a"}, "server": "s", "purpose": "p", "rules": [{"effect": "allow", "tool": "t"}]}
        )
    )
    bad_ttl = cli("mandate", "issue", policy, "--ttl", "90d", home=home)
    assert bad_ttl.returncode == 1 and "30 day" in bad_ttl.stderr


def test_toml_policy(tmp_path):
    home = Home(tmp_path / "h")
    cli("init", home=home, check=True)
    policy = tmp_path / "p.toml"
    policy.write_text(
        'server = "s"\npurpose = "p"\n[subject]\nagent = "a"\n'
        '[[rules]]\neffect = "allow"\ntool = "read_file"\n'
        '[rules.arguments.path]\npath_equals = "README.md"\n'
    )
    assert cli("mandate", "issue", policy, home=home).returncode == 0


def test_demo_setup_prints_integration_commands(tmp_path):
    home = Home(tmp_path / "h")
    out = cli("demo", "setup", "--workspace", tmp_path / "ws", home=home, check=True).stdout
    assert "claude mcp add" in out and "codex mcp add" in out
    assert (tmp_path / "ws" / "README.md").exists()
    refuse = cli("demo", "setup", "--workspace", home.root / "inside", home=home)
    assert refuse.returncode == 1


def test_end_to_end_demo():
    from agenttrust.demo.scenario import run_demo

    assert run_demo(keep=False, verbose=False) == 0


def _demo_with_slow_start(tmp_path, monkeypatch, ttls):
    """Run the demo with a proxy start slower than the first expiry TTL; return check 9."""
    import time

    from agenttrust.demo import scenario

    monkeypatch.setattr(scenario, "EXPIRY_TTLS", ttls)
    issue, client, slow = scenario.issue_mandate, scenario.Demo.client, []

    def issue_mandate(home, policy, ttl):
        slow.append(ttl == f"{ttls[0]}s")
        return issue(home, policy, ttl=ttl)

    def slow_client(self, *args, **kwargs):
        if slow and slow.pop():
            time.sleep(ttls[0] + 1.2)  # outlasts the shortest mandate
        return client(self, *args, **kwargs)

    monkeypatch.setattr(scenario, "issue_mandate", issue_mandate)
    monkeypatch.setattr(scenario.Demo, "client", slow_client)
    demo = scenario.Demo(tmp_path, verbose=False)
    demo.run()
    return next(s for s in demo.steps if s.number == "9")


def test_demo_expiry_check_survives_a_slow_proxy_start(tmp_path, monkeypatch):
    step = _demo_with_slow_start(tmp_path, monkeypatch, (1, 4))
    assert step.passed and step.observed == "allowed then denied" and "4s TTL" in step.title


def test_demo_expiry_check_reports_a_start_it_could_not_outrun(tmp_path, monkeypatch):
    step = _demo_with_slow_start(tmp_path, monkeypatch, (1,))
    assert not step.passed and step.observed == "denied then denied"  # never shown as allowed


def test_example_policies_are_valid():
    import pathlib

    from agenttrust.config import load_policy_file
    from agenttrust.ops import validate_policy

    examples = pathlib.Path(__file__).resolve().parents[1] / "examples" / "policies"
    files = sorted(examples.glob("*.json")) + sorted(examples.glob("*.toml"))
    assert files
    for f in files:
        validate_policy(load_policy_file(f))


def test_revoke_all_and_recover_cli(tmp_path):
    home = Home(tmp_path / "h")
    cli("init", home=home, check=True)
    policy = tmp_path / "p.json"
    policy.write_text(cli("policy", "example", home=home, check=True).stdout)
    mid = json.loads(cli("mandate", "issue", policy, "--json", home=home, check=True).stdout)["mandate_id"]
    assert cli("revoke", home=home).returncode == 2
    out = cli("revoke", "--all", "--reason", "incident", home=home, check=True).stdout
    assert "issued at or before" in out and "not cancelled" in out
    assert "revoked" in cli("mandate", "list", home=home, check=True).stdout
    home.revocations_path.write_text("{ corrupt")
    assert cli("doctor", home=home).returncode == 1
    out = cli("init", "--recover-revocations", home=home, check=True).stdout
    assert "recovered" in out
    base = ["check", "--mandate", mid, "--agent", "claude-code", "--server", "demo-fs"]
    r = cli(*base, "--tool", "read_file", "--arguments", '{"path":"README.md"}', home=home)
    assert r.returncode == 3 and json.loads(r.stdout)["reason"] == "revoked"


def test_server_add_options_after_name(tmp_path):
    # Regression: argparse.REMAINDER used to swallow options given after NAME (README's own example).
    home = Home(tmp_path / "h")
    cli("init", home=home, check=True)
    pinned = tmp_path / "srv.py"
    pinned.write_text("print(1)\n")
    cli(
        "server",
        "add",
        "gh",
        "--env",
        "TOKEN=synthetic",
        "--pin",
        pinned,
        "--",
        "python3",
        "-m",
        "srv",
        "--flag",
        home=home,
        check=True,
    )
    prof = home.server("gh")
    assert prof.command == "python3" and prof.args == ("-m", "srv", "--flag")
    assert prof.env == {"TOKEN": "synthetic"} and str(pinned.resolve()) in prof.pins
