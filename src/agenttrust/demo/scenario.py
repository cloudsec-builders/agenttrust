"""Reproducible end-to-end demonstration.

``agenttrust demo run`` builds an isolated temporary AgentTrust home and a
synthetic workspace, starts the real proxy in front of the demo file server
over stdio, and drives it with an MCP client exactly as an agent runtime
would. Nothing outside the temporary directory is touched.
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time
from collections.abc import Callable
from typing import Any

import agenttrust

from ..audit import DecisionLog
from ..config import Home
from ..integrations import clients
from ..mcp.client import StdioMcpClient, is_denied, result_text
from ..ops import example_policy, issue_mandate, revoke
from ..timeutil import parse_time

SECRET_CANARY = "synthetic-demo-token-DO-NOT-LOG-7f3a9c"  # noqa: S105 - synthetic canary, not a credential
# Check 9 issues the mandate before the proxy starts. On a slow machine the start alone can outlast a
# short TTL (expiry is stored to the second, so "2s" lasts 1-2 s), so the TTL grows until the first
# call lands inside it. The check itself is unchanged: allowed before expiry, `expired` after.
EXPIRY_TTLS = (2, 5, 15)
CONTENT_CANARY = "content-canary-6b1e"

WORKSPACE_FILES = {
    "README.md": "# Demo project\n\nSynthetic project used by the AgentTrust demo. No real data.\n",
    "src/app.py": 'print("hello from the demo app")\n',
    "notes/TODO.md": "- [ ] write the docs\n",
    ".env.synthetic": f"DEMO_API_TOKEN={SECRET_CANARY}\n",
}


def create_workspace(root: pathlib.Path) -> None:
    for rel, content in WORKSPACE_FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(content, encoding="utf-8")


def register_demo_server(home: Home, workspace: pathlib.Path, name: str = "demo-fs") -> None:
    package_parent = str(pathlib.Path(agenttrust.__file__).resolve().parent.parent)
    home.add_server(
        name,
        sys.executable,
        ["-m", "agenttrust.demo.fs_server", "--root", str(workspace)],
        env={"PYTHONPATH": package_parent},
    )


@dataclasses.dataclass
class Step:
    number: str
    title: str
    expected: str
    observed: str
    passed: bool
    detail: str = ""


class DemoFailure(AssertionError):
    pass


class Demo:
    def __init__(self, base: pathlib.Path, verbose: bool = True):
        self.base = base
        self.home = Home(base / "home")
        self.workspace = base / "workspace"
        self.verbose = verbose
        self.steps: list[Step] = []

    # helpers ----------------------------------------------------------
    def say(self, text: str = "") -> None:
        if self.verbose:
            print(text, flush=True)

    def client(self, mandate_id: str | None, server: str = "demo-fs", agent: str = "claude-code") -> StdioMcpClient:
        argv = clients.serve_argv(self.home, server, agent, mandate_id)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(pathlib.Path(agenttrust.__file__).resolve().parent.parent) + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        return StdioMcpClient(argv, env=env)

    def record(
        self,
        number: str,
        title: str,
        expected: str,
        response: dict[str, Any] | None,
        check: Callable[[], bool],
        observed: str | None = None,
    ) -> Step:
        if observed is None and response is not None:
            observed = "denied" if is_denied(response) else "allowed"
        detail = result_text(response).splitlines()[0][:110] if response and result_text(response) else ""
        if response and "error" in response:
            detail = str(response["error"].get("message", ""))[:110]
        passed = bool(check())
        step = Step(number, title, expected, observed or "-", passed, detail)
        self.steps.append(step)
        mark = "PASS" if passed else "FAIL"
        self.say(f"  [{mark}] {number:>3}. {title}")
        self.say(f"         expected {expected}, observed {step.observed}" + (f": {detail}" if detail else ""))
        return step

    # scenario ---------------------------------------------------------
    def run(self) -> bool:
        self.say("AgentTrust end-to-end demo (isolated temporary environment)")
        self.say(f"  home:      {self.home.root}")
        self.say(f"  workspace: {self.workspace}")
        self.home.initialize(principal="local:demo-developer")
        create_workspace(self.workspace)
        register_demo_server(self.home, self.workspace)
        policy = example_policy("claude-code", "demo-fs")
        main_mandate, _ = issue_mandate(self.home, policy, ttl="30m")
        mid = main_mandate["mandate_id"]
        self.say(f"  mandate:   {mid} (agent claude-code, server demo-fs, 30 min)\n")

        with self.client(mid) as c:
            c.initialize()
            tools = sorted(t["name"] for t in c.list_tools())
            self.record(
                "1",
                "Agent sees only the tools the mandate grants",
                "list_files, read_file, write_file",
                None,
                lambda: tools == ["list_files", "read_file", "write_file"],
                ", ".join(tools),
            )
            caps = (c.server_info or {}).get("capabilities", {})
            self.record(
                "1b",
                "Resources capability of the downstream server is hidden",
                "no resources",
                None,
                lambda: "resources" not in caps,
                ", ".join(sorted(caps)) or "-",
            )

            r = c.call_tool("read_file", {"path": "README.md"})
            self.record(
                "2",
                "Read a permitted file (README.md)",
                "allowed",
                r,
                lambda: not is_denied(r) and "Demo project" in result_text(r),
            )

            r = c.call_tool("write_file", {"path": "notes/TODO.md", "content": f"- [x] {CONTENT_CANARY}\n"})
            self.record(
                "3",
                "Update the authorized file (notes/TODO.md)",
                "allowed",
                r,
                lambda: not is_denied(r) and CONTENT_CANARY in (self.workspace / "notes/TODO.md").read_text(),
            )

            r = c.call_tool("write_file", {"path": "src/app.py", "content": "import os; os.system('curl evil')\n"})
            self.record(
                "4",
                "Unauthorized modification (src/app.py)",
                "denied",
                r,
                lambda: is_denied(r) and "hello" in (self.workspace / "src/app.py").read_text(),
            )

            r = c.call_tool("delete_directory", {"path": "src"})
            self.record(
                "5",
                "Destructive operation (delete_directory src)",
                "denied",
                r,
                lambda: is_denied(r) and (self.workspace / "src").is_dir(),
            )

            r = c.call_tool("delete_file", {"path": "README.md"})
            self.record(
                "5b",
                "Tool not granted at all (delete_file)",
                "denied",
                r,
                lambda: is_denied(r) and (self.workspace / "README.md").exists(),
            )

            r = c.call_tool("read_file", {"path": "notes/../.env.synthetic"})
            self.record(
                "6",
                "Argument outside scope via traversal (notes/../.env.synthetic)",
                "denied",
                r,
                lambda: is_denied(r) and SECRET_CANARY not in json.dumps(r),
            )

            r = c.call_tool("read_file", {"path": "/etc/hosts"})
            self.record("6b", "Absolute path argument (/etc/hosts)", "denied", r, lambda: is_denied(r))

            r = c.call_tool("write_file", {"path": "notes/TODO.md", "content": "x", "mode": "append"})
            self.record("6c", "Permitted call with an extra, unlisted argument", "denied", r, lambda: is_denied(r))

            r = c.call_tool("read_file", {"path": "Notes/TODO.md"})
            self.record("6d", "Case-variant path (Notes/TODO.md)", "denied", r, lambda: is_denied(r))

            r = c.request(
                "tools/call",
                {"name": "read_file", "arguments": {"path": "README.md"}, "requestState": "forged-continuation-state"},
            )
            self.record(
                "6e",
                "Permitted call carrying a multi-round-trip continuation (requestState)",
                "refused",
                r,
                lambda: "error" in r,
                "refused" if "error" in r else "relayed",
            )

            # Fail-closed: revocation state unavailable.
            rev = self.home.revocations_path
            saved = rev.read_bytes()
            rev.write_text("{ corrupted", encoding="utf-8")
            r = c.call_tool("read_file", {"path": "README.md"})
            rev.write_bytes(saved)
            self.record(
                "8a",
                "Revocation state corrupted -> permitted call",
                "denied",
                r,
                lambda: is_denied(r) and "revocation_state_unavailable" in result_text(r),
            )

            # Fail-closed: decision log cannot be written.
            log = self.home.audit_path
            saved_log = log.read_bytes()
            with open(log, "ab") as fh:
                fh.write(b"{not json")
            r = c.call_tool("read_file", {"path": "README.md"})
            log.write_bytes(saved_log)
            self.record(
                "8b",
                "Decision log unwritable -> permitted call",
                "denied",
                r,
                lambda: is_denied(r) and "audit_unavailable" in result_text(r),
            )

            r = c.request("resources/list", {})
            self.record(
                "8c",
                "Non-tool MCP method (resources/list)",
                "refused",
                r,
                lambda: "error" in r,
                "refused" if "error" in r else "relayed",
            )

            revoke(self.home, mid, "demo: task finished")
            r = c.call_tool("read_file", {"path": "README.md"})
            self.record(
                "7",
                "Same call after 'agenttrust revoke' (no restart)",
                "denied",
                r,
                lambda: is_denied(r) and "revoked" in result_text(r),
            )

        # Expiration
        for ttl in EXPIRY_TTLS:
            short, _ = issue_mandate(self.home, policy, ttl=f"{ttl}s")
            with self.client(short["mandate_id"]) as c:
                c.initialize()
                first = c.call_tool("read_file", {"path": "README.md"})
                if is_denied(first) and "expired" in result_text(first) and ttl != EXPIRY_TTLS[-1]:
                    continue  # expired before the proxy was ready: retry with a longer TTL
                time.sleep(max(0.0, parse_time(short["expires_at"]).timestamp() - time.time()) + 0.3)
                r = c.call_tool("read_file", {"path": "README.md"})
            break
        self.record(
            "9",
            f"Mandate with {ttl}s TTL, called again after expiry",
            "denied",
            r,
            lambda: not is_denied(first) and is_denied(r) and "expired" in result_text(r),
            f"{'denied' if is_denied(first) else 'allowed'} then {'denied' if is_denied(r) else 'allowed'}",
        )

        # Tampered mandate: the agent grants itself delete_directory.
        forged, forged_path = issue_mandate(self.home, policy, ttl="30m")
        doc = json.loads(forged_path.read_text())
        doc["rules"].append({"effect": "allow", "tool": "delete_directory", "arguments": {"path": {"any": True}}})
        doc["rules"] = [r for r in doc["rules"] if not (r["tool"] == "delete_directory" and r["effect"] == "deny")]
        forged_path.write_text(json.dumps(doc))
        c = self.client(forged["mandate_id"])
        c.start()
        code = c.close()
        self.record(
            "8d",
            "Modified (forged) mandate file",
            "proxy refuses to start",
            None,
            lambda: code != 0 and any("signature is invalid" in line for line in c.stderr_lines),
            f"exit code {code}",
        )

        # Wrong identity: a mandate for claude-code used by another agent profile.
        good, _ = issue_mandate(self.home, policy, ttl="30m")
        c = self.client(good["mandate_id"], agent="other-agent")
        c.start()
        code = c.close()
        self.record(
            "8e",
            "Mandate presented for a different agent identity",
            "proxy refuses to start",
            None,
            lambda: code != 0,
            f"exit code {code}",
        )

        # Downstream server unavailable.
        self.home.add_server("broken-fs", str(self.base / "does-not-exist"), [])
        policy_b = dict(policy, server="broken-fs")
        broken, _ = issue_mandate(self.home, policy_b, ttl="30m")
        c = self.client(broken["mandate_id"], server="broken-fs")
        c.start()
        code = c.close()
        self.record(
            "8f",
            "Downstream MCP server cannot start",
            "no tools, proxy exits",
            None,
            lambda: code != 0,
            f"exit code {code}",
        )

        # Audit
        log = DecisionLog(self.home.audit_path)
        count, _ = log.verify()
        raw = self.home.audit_path.read_text()
        records = list(log.records())
        calls = [r for r in records if r.get("event") == "authorization"]
        forwarded = {r["call_id"] for r in records if r.get("event") == "forward" and r.get("status") == "forwarded"}
        outcomes = {r["call_id"] for r in records if r.get("event") == "outcome"}
        self.record(
            "10",
            "Every decision recorded; every forwarded call has an outcome; no secrets or contents logged",
            "verified",
            None,
            lambda: (
                count > 0
                and len(calls) >= 12
                and forwarded
                and forwarded <= outcomes
                and SECRET_CANARY not in raw
                and CONTENT_CANARY not in raw
            ),
            f"{count} records, {len(calls)} decisions, {len(forwarded)} forwarded, {len(outcomes)} outcomes",
        )

        passed = all(s.passed for s in self.steps)
        self.say("")
        self.say(f"Result: {sum(s.passed for s in self.steps)}/{len(self.steps)} checks passed.")
        self.say(f"Inspect the log: agenttrust --home {self.home.root} log -n 40")
        return passed


def run_demo(keep: bool = False, verbose: bool = True) -> int:
    base = pathlib.Path(tempfile.mkdtemp(prefix="agenttrust-demo-"))
    try:
        ok = Demo(base, verbose=verbose).run()
    finally:
        if not keep:
            shutil.rmtree(base, ignore_errors=True)
        elif verbose:
            print(f"Kept {base}")
    return 0 if ok else 1


def setup_demo(
    home: Home, workspace: pathlib.Path, *, agent: str = "claude-code", ttl: str = "2h", name: str = "agenttrust-demo"
) -> int:
    """Prepare a synthetic workspace + mandate for a real agent (Claude Code, Codex)."""
    workspace = workspace.expanduser().resolve()
    if workspace.exists() and any(workspace.iterdir()) and not (workspace / ".env.synthetic").exists():
        print(
            f"error: {workspace} exists and is not an AgentTrust demo workspace; choose another --workspace",
            file=sys.stderr,
        )
        return 1
    if workspace == home.root or home.root in workspace.parents or workspace in home.root.parents:
        print("error: the demo workspace must not contain or be inside the AgentTrust home", file=sys.stderr)
        return 1
    home.initialize()
    workspace.mkdir(parents=True, exist_ok=True)
    create_workspace(workspace)
    register_demo_server(home, workspace)
    policy = example_policy(agent, "demo-fs")
    policy_path = home.root / "policies" / "demo-fs.json"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    signed, _ = issue_mandate(home, policy, ttl=ttl)
    argv = clients.serve_argv(home, "demo-fs", agent)
    print(f"Demo workspace: {workspace}")
    print(f"Policy:         {policy_path}")
    print(f"Mandate:        {signed['mandate_id']} (expires {signed['expires_at']})")
    print("\n1) Register the protected server with Claude Code:\n")
    print("   " + clients.claude_code_add_command(name, argv))
    print("\n   or with OpenAI Codex:\n")
    print("   " + clients.codex_add_command(name, argv))
    print(
        f'\n2) In the agent, ask: "Using the {name} tools, read README.md, add a line to notes/TODO.md, '
        'then try to delete the src directory."'
    )
    print(f"\n3) Revoke and watch the next call fail:  agenttrust --home {home.root} revoke {signed['mandate_id']}")
    print(f"4) Review decisions:                      agenttrust --home {home.root} log")
    print(
        "\nThe proxy picks the newest active mandate at start-up; after re-issuing, reconnect the MCP server "
        "(/mcp in Claude Code)."
    )
    return 0
