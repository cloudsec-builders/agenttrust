"""``agenttrust`` command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import stat
import sys
from typing import Any

from . import __version__
from .config import Home

EXIT_OK, EXIT_ERROR, EXIT_INVALID, EXIT_DENY = 0, 1, 2, 3
from .config import BROKER_SOCKET as DEFAULT_SOCKET  # noqa: E402
from .config import TOOLS_SOCKET  # noqa: E402


def _home(args: argparse.Namespace) -> Home:
    return Home(pathlib.Path(args.home) if args.home else None)


def _err(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))


# ----------------------------------------------------------------- init
def cmd_init(args: argparse.Namespace) -> int:
    home = _home(args)
    actions = home.initialize(
        principal=args.principal, recover_revocations=args.recover_revocations, issuer_key=not args.no_issuer_key
    )
    for a in actions:
        print(f"  {a}")
    print(f"AgentTrust home ready: {home.root}" + ("" if actions else " (already initialized)"))
    print("Next: 'agenttrust demo run' for a self-contained demo, or 'agenttrust demo setup' for Claude Code.")
    return EXIT_OK


# --------------------------------------------------------------- policy
def cmd_policy_example(args: argparse.Namespace) -> int:
    from .ops import example_policy

    _print_json(example_policy(args.agent, args.server))
    return EXIT_OK


def cmd_policy_draft(args: argparse.Namespace) -> int:
    from .canonical import strict_loads
    from .ops import draft_policy

    _print_json(draft_policy(strict_loads(pathlib.Path(args.tools).read_bytes()), args.agent, args.server))
    return EXIT_OK


def cmd_policy_suggest(args: argparse.Namespace) -> int:
    from .ops import suggest_policy

    policy, warnings = suggest_policy(_home(args), args.mandate)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    _print_json(policy)
    return EXIT_OK


def cmd_policy_validate(args: argparse.Namespace) -> int:
    from .config import load_policy_file
    from .ops import validate_policy

    validate_policy(load_policy_file(pathlib.Path(args.policy)))
    print(f"{args.policy}: valid")
    if "CHANGE_ME" in pathlib.Path(args.policy).read_text():
        print("warning: the policy still contains CHANGE_ME placeholders; 'mandate issue' refuses it", file=sys.stderr)
    return EXIT_OK


# -------------------------------------------------------------- mandate
def cmd_mandate_issue(args: argparse.Namespace) -> int:
    from .config import load_policy_file
    from .ops import issue_mandate

    home = _home(args)
    policy = load_policy_file(pathlib.Path(args.policy))
    if "CHANGE_ME" in json.dumps(policy):
        _err("the policy still contains CHANGE_ME placeholders: replace them before issuing")
        return EXIT_INVALID
    from .canonical import strict_loads

    pins = strict_loads(pathlib.Path(args.pin_tools).read_bytes()) if args.pin_tools else None
    signed, path = issue_mandate(home, policy, ttl=args.ttl, audience=args.audience, pin_tools=pins)
    if args.json:
        _print_json(signed)
    else:
        print(f"Issued mandate {signed['mandate_id']}")
        print(f"  agent:   {signed['subject']['agent']}")
        print(f"  server:  {signed['server']}")
        print(f"  expires: {signed['expires_at']}")
        print(f"  file:    {path}")
    return EXIT_OK


def cmd_mandate_list(args: argparse.Namespace) -> int:
    from .ops import mandate_status

    home = _home(args)
    rows = [mandate_status(home, p).as_dict() for p in home.iter_mandate_files()]
    if args.json:
        _print_json(rows)
        return EXIT_OK
    if not rows:
        print("No mandates. Issue one with 'agenttrust mandate issue POLICY'.")
        return EXIT_OK
    print(f"{'MANDATE':28} {'STATE':14} {'AGENT':18} {'SERVER':14} EXPIRES")
    for r in rows:
        print(
            f"{(r['mandate_id'] or pathlib.Path(r['path']).name):28} {r['state']:14} "
            f"{(r['agent'] or '-'):18} {(r['server'] or '-'):14} {r['expires_at'] or '-'}"
        )
    return EXIT_OK


def cmd_mandate_inspect(args: argparse.Namespace) -> int:
    from .canonical import strict_loads
    from .ops import mandate_status

    home = _home(args)
    path = home.resolve_mandate_file(args.mandate)
    status = mandate_status(home, path)
    if args.json:
        _print_json({"status": status.as_dict(), "mandate": strict_loads(path.read_bytes())})
        return EXIT_OK
    info = status.as_dict()
    for key in (
        "mandate_id",
        "state",
        "signature",
        "issuer",
        "agent",
        "server",
        "purpose",
        "not_before",
        "expires_at",
        "path",
        "error",
    ):
        if info.get(key):
            print(f"{key:11} {info[key]}")
    if status.mandate:
        print("rules:")
        for rule in status.mandate.rules:
            args_desc = (
                ", ".join(
                    f"{n} {c.op} {json.dumps(c.value if not isinstance(c.value, tuple) else list(c.value))}"
                    for n, c in rule.arguments.items()
                )
                or "(no argument constraints)"
            )
            extra = " +any other args" if rule.additional_arguments == "allow" else ""
            print(f"  [{rule.index}] {rule.effect.upper():5} {rule.tool}: {args_desc}{extra}")
    return EXIT_OK if status.state != "invalid" else EXIT_ERROR


REVOCATION_EFFECT = (
    "Effect: running proxies refuse every call of this mandate that has not been forwarded yet. "
    "Operations already forwarded to the downstream server are not cancelled."
)


def cmd_revoke(args: argparse.Namespace) -> int:
    from .ops import revoke, revoke_all

    if args.all:
        if args.mandate:
            _err("give either a mandate or --all, not both")
            return EXIT_INVALID
        cutoff = revoke_all(_home(args), args.reason or "")
        print(f"Revoked every mandate issued at or before {cutoff}.")
        print(REVOCATION_EFFECT.replace("this mandate", "those mandates"))
        return EXIT_OK
    if not args.mandate:
        _err("give a mandate id or file, or --all")
        return EXIT_INVALID
    mandate_id, changed = revoke(_home(args), args.mandate, args.reason or "")
    print(f"{'Revoked' if changed else 'Already revoked'}: {mandate_id}")
    print(REVOCATION_EFFECT)
    return EXIT_OK


# ---------------------------------------------------------------- check
def cmd_check(args: argparse.Namespace) -> int:
    if args.action is not None or args.resource is not None:
        # Version 1 compatibility path (unsigned v1 mandates, exact action/resource).
        if not (args.mandate and args.agent and args.action and args.resource):
            _err("v1 check requires --mandate, --agent, --action and --resource")
            return EXIT_INVALID
        from .legacy import run_check

        return run_check(
            pathlib.Path(args.mandate),
            args.agent,
            args.action,
            args.resource,
            pathlib.Path(args.audit) if args.audit else None,
        )

    from .audit import DecisionLog
    from .canonical import strict_loads
    from .errors import AgentTrustError
    from .ops import load_for_check
    from .revocation import RevocationStore
    from .service import Authorizer, TrustedContext

    if not (args.mandate and args.agent and args.server and args.tool):
        _err("check requires --mandate, --agent, --server and --tool (or v1 --action/--resource)")
        return EXIT_INVALID
    home = _home(args)
    try:
        arguments = strict_loads(args.arguments) if args.arguments else {}
        mandate = load_for_check(home, args.mandate)
    except AgentTrustError as exc:
        print(json.dumps({"decision": "deny", "reason": "invalid_input", "error": str(exc)}), file=sys.stderr)
        return EXIT_INVALID
    log_path = pathlib.Path(args.audit) if args.audit else home.audit_path
    authorizer = Authorizer(
        mandate,
        TrustedContext(args.agent, args.server, args.session),
        RevocationStore(home.revocations_path),
        DecisionLog(log_path),
    )
    decision = authorizer.authorize_tool_call(args.tool, arguments)
    print(json.dumps({"mandate_id": mandate.mandate_id, "tool": args.tool, **decision.as_dict()}, sort_keys=True))
    return EXIT_OK if decision.allowed else EXIT_DENY


# --------------------------------------------------------------- server
def cmd_server_add(args: argparse.Namespace) -> int:
    home = _home(args)
    command = args.server_command
    if not command:
        _err("give the downstream server command after '--'")
        return EXIT_INVALID
    env = {}
    for item in args.env or []:
        key, sep, value = item.partition("=")
        if not sep or not key:
            _err(f"--env expects KEY=VALUE, got {item!r}")
            return EXIT_INVALID
        env[key] = value
    home.add_server(
        args.name, command[0], command[1:], env=env, inherit_env=args.inherit_env, cwd=args.cwd, pins=args.pin
    )
    print(f"Server profile {args.name!r} saved in {home.config_path}")
    if env:
        print("  Its environment values are stored in that file (0600). Prefer short-lived credentials.")
    return EXIT_OK


def cmd_server_credentials(args: argparse.Namespace) -> int:
    from .canonical import strict_loads
    from .credentials import save_spec

    home = _home(args)
    home.server(args.name)  # the profile must exist
    path = save_spec(home.root, args.name, strict_loads(pathlib.Path(args.spec).read_bytes()))
    print(f"Short-lived credentials for {args.name!r} will be minted per session ({path}, 0600).")
    return EXIT_OK


def cmd_server_list(args: argparse.Namespace) -> int:
    for name, prof in sorted(_home(args).servers().items()):
        env_names = ", ".join(sorted(prof.env)) or "-"
        print(f"{name}: {prof.command} {' '.join(prof.args)}  (env: {env_names}; inherit_env={prof.inherit_env})")
    return EXIT_OK


# ---------------------------------------------------------------- serve
def cmd_serve(args: argparse.Namespace) -> int:
    from .errors import AgentTrustError
    from .mcp.proxy import McpProxy
    from .service import Authorizer, TrustedContext, find_current_mandate

    home = _home(args)
    try:
        profile = home.server(args.server)
        argv = profile.argv()
        path = (
            home.resolve_mandate_file(args.mandate)
            if args.mandate
            else find_current_mandate(home, args.agent, args.server)
        )
        context = TrustedContext(agent=args.agent, server=args.server, session=args.session)
        authorizer = Authorizer.from_home(home, path, context)
        m = authorizer.mandate
        if m.agent != args.agent or m.server != args.server:
            raise AgentTrustError(
                f"mandate {m.mandate_id} is for agent {m.agent!r} on server {m.server!r}, "
                f"not agent {args.agent!r} on server {args.server!r}"
            )
    except AgentTrustError as exc:
        _err(f"refusing to start the protected MCP server: {exc}")
        from .audit import DecisionLog

        try:
            DecisionLog(home.audit_path).append(
                {"event": "serve_refused", "agent": args.agent, "server": args.server, "detail": str(exc)[:300]}
            )
        except AgentTrustError:
            pass
        return EXIT_ERROR
    print(
        f"[agenttrust] enforcing mandate {m.mandate_id} for agent {m.agent!r} on {profile.name!r} "
        f"(expires {m.raw['expires_at']})",
        file=sys.stderr,
    )
    if args.observe:
        import datetime as dt

        from .timeutil import parse_duration, utcnow

        try:
            span = parse_duration(args.observe)
        except AgentTrustError as exc:
            _err(str(exc))
            return EXIT_INVALID
        if span > dt.timedelta(hours=1):
            _err("--observe is limited to 1h")
            return EXIT_INVALID
        authorizer.observe_until = utcnow() + span
        print(
            f"[agenttrust] WARNING: OBSERVATION MODE until {authorizer.observe_until.isoformat()}: calls the "
            "mandate does not plan are FORWARDED and logged. Not an enforcement mode.",
            file=sys.stderr,
        )
        authorizer.record_event({"event": "observe_mode_started", "until": authorizer.observe_until.isoformat()})
    from .credentials import session_for

    try:
        env, minted = profile.launch_env(session_for(m))
    except AgentTrustError as exc:
        _err(f"refusing to start the protected MCP server: {exc}")
        return EXIT_ERROR
    proxy = McpProxy(authorizer, argv, env=env, cwd=profile.cwd)
    import signal

    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: proxy.stop())
    code = proxy.run()
    if minted and minted.revoke:
        try:
            minted.revoke()
        except AgentTrustError as exc:
            print(f"[agenttrust] could not revoke the session credential: {exc}", file=sys.stderr)
    # The client-reader thread may still be blocked on stdin; a normal
    # interpreter shutdown would abort on the locked stdin buffer. All state
    # (decision log, downstream process) is already flushed and closed here.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(code)


# --------------------------------------------------------------- broker
def cmd_issuer_trust(args: argparse.Namespace) -> int:
    from .issuers import trust_issuer

    scope = {
        "principal": args.principal,
        "agents": [a for a in args.agents.split(",") if a],
        "servers": [x for x in args.servers.split(",") if x],
        "max_ttl": args.max_ttl,
    }
    if args.not_after:
        scope["not_after"] = args.not_after
    key_id = trust_issuer(_home(args).root, pathlib.Path(args.public_key).read_bytes(), scope)
    print(f"Trusted {key_id} for {scope['principal']}: agents {scope['agents']}, servers {scope['servers']}")
    return EXIT_OK


def cmd_tools(args: argparse.Namespace) -> int:
    from .ops import fetch_tools

    _print_json(fetch_tools(_home(args), args.server))
    return EXIT_OK


def cmd_remote(args: argparse.Namespace) -> int:
    from .broker import remote
    from .canonical import strict_loads

    if args.sub == "info":
        request: dict = {"op": "info"}
    elif args.sub == "tools":
        request = {"op": "tools", "server": args.server}
    elif args.sub == "submit":
        request = {"op": "submit", "mandate": strict_loads(pathlib.Path(args.mandate).read_bytes())}
    elif args.all == bool(args.mandate_id):
        _err("give a mandate id or --all")
        return EXIT_INVALID
    else:
        request = {"op": "revoke", "all": True} if args.all else {"op": "revoke", "mandate_id": args.mandate_id}
    try:
        reply = remote(args.socket, request)
    except OSError as exc:
        _err(f"cannot reach the broker at {args.socket}: {exc}")
        return EXIT_ERROR
    if not reply.get("ok"):
        _err(f"broker refused: {reply.get('error', 'no answer')}")
        return EXIT_ERROR
    _print_json(reply["tools"] if args.sub == "tools" else {k: v for k, v in reply.items() if k != "ok"})
    return EXIT_OK


def cmd_broker(args: argparse.Namespace) -> int:
    from .broker import serve_socket

    serve_socket(_home(args), pathlib.Path(args.socket))
    return EXIT_OK


def cmd_broker_install(args: argparse.Namespace) -> int:
    from .install import install

    for line in install(
        args.agent_user, args.agent, _csv(args.servers), args.tools_writable or [], start=not args.no_start
    ):
        print(f"  {line}")
    print("Next: trust an issuer ('issuer trust'), add servers ('broker add-server'), then issue mandates.")
    return EXIT_OK


def cmd_broker_allow(args: argparse.Namespace) -> int:
    from .install import allow

    allow(args.user, args.agent, _csv(args.servers), revoker=args.revoker)
    print(f"{args.user}: {'may revoke' if args.revoker else f'agent {args.agent!r} on {_csv(args.servers)}'}")
    return EXIT_OK


def cmd_broker_add_server(args: argparse.Namespace) -> int:
    from .install import add_server

    add_server(args.name, args.server_command, args.env or [], args.pin or [])
    print(f"Server {args.name!r}: command and credentials on the tools host, connect shim on the broker.")
    return EXIT_OK


def _csv(value: str | None) -> list[str]:
    return [v for v in (value or "").split(",") if v]


def cmd_host(args: argparse.Namespace) -> int:
    import pwd

    from .broker import serve_host

    uids = {int(u) if u.isdigit() else pwd.getpwnam(u).pw_uid for u in args.allow_user or []}
    serve_host(_home(args), pathlib.Path(args.socket), uids)
    return EXIT_OK


def cmd_connect(args: argparse.Namespace) -> int:
    from .broker import connect

    return connect(args.socket, args.server, args.agent)


# ------------------------------------------------------------------ log
def cmd_log(args: argparse.Namespace) -> int:
    from .audit import DecisionLog, format_record

    log = DecisionLog(pathlib.Path(args.file) if args.file else _home(args).audit_path)
    records = log.tail(args.n)
    if args.tool:
        records = [r for r in records if r.get("tool") == args.tool]
    if args.decision:
        records = [r for r in records if r.get("decision") == args.decision]
    for r in records:
        print(json.dumps(r, sort_keys=True) if args.json else format_record(r))
    if not records and not args.json:
        print(f"No matching records in {log.path}")
    return EXIT_OK


def cmd_log_verify(args: argparse.Namespace) -> int:
    from .audit import DecisionLog

    log = DecisionLog(pathlib.Path(args.file) if args.file else _home(args).audit_path)
    count, head = log.verify()
    print(f"OK: {count} records, chain head {head[:16]}…")
    print(
        "Note: a hash chain detects edits by anyone who does not rewrite the whole file; "
        "it is not tamper-proof evidence."
    )
    return EXIT_OK


# --------------------------------------------------------------- doctor
def cmd_doctor(args: argparse.Namespace) -> int:
    from .audit import DecisionLog
    from .errors import AgentTrustError
    from .ops import mandate_status
    from .revocation import RevocationStore
    from .signing import IssuerKey, load_trusted_keys

    home = _home(args)
    failures = 0

    def report(level: str, message: str) -> None:
        nonlocal failures
        failures += level == "FAIL"
        print(f"[{level:4}] {message}")

    report("OK" if sys.version_info >= (3, 11) else "FAIL", f"Python {sys.version.split()[0]}")
    try:
        import cryptography

        report("OK", f"cryptography {cryptography.__version__}")
    except ImportError:
        report("FAIL", "cryptography is not installed (pip install cryptography)")
    if not home.exists():
        report("FAIL", f"{home.root} is not initialized; run 'agenttrust init'")
        return EXIT_ERROR
    report("OK", f"home {home.root}")
    if os.name == "posix":
        mode = stat.S_IMODE(home.root.stat().st_mode)
        report("OK" if mode & 0o077 == 0 else "WARN", f"home permissions {oct(mode)} (expected 0o700)")
        if home.private_key_path.exists():
            kmode = stat.S_IMODE(home.private_key_path.stat().st_mode)
            report("OK" if kmode & 0o077 == 0 else "FAIL", f"issuer key permissions {oct(kmode)} (expected 0o600)")
    has_grants = (home.root / "broker.toml").exists()
    isolated = has_grants or (home.root / "no_issuer_key").exists()
    if not isolated:
        report(
            "WARN",
            "security mode: same OS user (serve). Any process running as this user, including an agent with a "
            "shell, can read this home and its issuer key and use tools without AgentTrust; only MCP tool calls "
            "routed through AgentTrust are checked. For an OS-user boundary, use broker mode "
            "(docs/BROKER_ARCHITECTURE.md)",
        )
    elif home.private_key_path.exists():
        report("FAIL", f"security mode: broker, but {home.private_key_path} exists; keep issuer keys off the broker")
    else:
        report("OK", "security mode: broker (broker or tools host home); no issuer key in this home, as expected")
    if has_grants:
        from .broker import load_grants

        try:
            grants = load_grants(home)
            report("OK", f"broker.toml: {len(grants)} agent mapping(s)")
            for g in grants:
                if g.uid in (0, home.root.stat().st_uid):
                    report(
                        "FAIL",
                        f"agent {g.agent!r} is mapped to uid {g.uid}, which can read and change this home; "
                        "run the agent as its own OS user and map that uid",
                    )
        except AgentTrustError as exc:
            report("FAIL", str(exc))
    elif isolated:
        # The tools host home looks the same as a broker home that was never mapped.
        report("WARN", "no broker.toml: normal for the tools host home, but a broker does not start without it")
    cwd = pathlib.Path.cwd().resolve()
    if cwd == home.root or home.root in cwd.parents or cwd in home.root.parents:
        report(
            "WARN",
            "the current directory contains or is inside the AgentTrust home; an agent working "
            "here may be able to read or change mandates",
        )
    try:
        cfg = home.load_config()
        report("OK", f"config {home.config_path} (issuer {cfg['issuer']['principal']})")
    except AgentTrustError as exc:
        report("FAIL", str(exc))
        return EXIT_ERROR
    try:
        trusted = load_trusted_keys(home.trusted_keys_dir)
        if not isolated:
            key = IssuerKey.load(home.private_key_path)
            report(
                "OK" if key.key_id in trusted else "WARN",
                f"issuer key {key.key_id}" + ("" if key.key_id in trusted else " is not in trusted_keys/"),
            )
        report("OK", f"{len(trusted)} trusted key(s)")
    except AgentTrustError as exc:
        report("FAIL", str(exc))
    try:
        revoked = RevocationStore(home.revocations_path).all()
        report("OK", f"revocation state readable ({len(revoked)} revoked)")
    except AgentTrustError as exc:
        report(
            "FAIL",
            f"{exc} (all tool calls are denied; if it is corrupt, "
            "'agenttrust init --recover-revocations' rebuilds it and revokes every existing mandate)",
        )
    try:
        count, _ = DecisionLog(home.audit_path).verify()
        report("OK", f"decision log chain verified ({count} records)")
    except AgentTrustError as exc:
        report("FAIL", f"decision log: {exc} (allowed calls will be denied until fixed)")
    try:
        servers = home.servers()
    except AgentTrustError as exc:
        report("FAIL", str(exc))
        servers = {}
    for name, prof in sorted(servers.items()):
        found = shutil.which(prof.command) or (pathlib.Path(prof.command).is_file() and prof.command)
        report(
            "OK" if found else "FAIL", f"server {name!r}: command {prof.command!r}" + ("" if found else " not found")
        )
    if not servers:
        report("WARN", "no server profiles; add one with 'agenttrust server add' or 'agenttrust demo setup'")
    active = 0
    for path in home.iter_mandate_files():
        st = mandate_status(home, path)
        active += st.state == "active"
        level = "FAIL" if st.state == "invalid" else "OK"
        report(
            level, f"mandate {path.stem}: {st.state}; signature {st.signature}" + (f" ({st.error})" if st.error else "")
        )
    if not active:
        report("WARN", "no active mandate")
    print("Healthy." if not failures else f"{failures} problem(s) found.")
    return EXIT_OK if not failures else EXIT_ERROR


# ----------------------------------------------------------- mcp-config
def cmd_mcp_config(args: argparse.Namespace) -> int:
    from .integrations import clients

    home = _home(args)
    argv = clients.serve_argv(home, args.server, args.agent, args.mandate)
    name = args.name
    if args.client == "claude-code":
        print("# Register with Claude Code (local scope):")
        print(clients.claude_code_add_command(name, argv))
        print("\n# Or add this to .mcp.json / pass it with --mcp-config:")
        _print_json(clients.mcp_json(name, argv))
        print("\n# Recommended Claude Code settings so the agent cannot read or edit AgentTrust state:")
        _print_json(clients.claude_code_hardening(home))
    elif args.client == "codex":
        print("# Register with OpenAI Codex:")
        print(clients.codex_add_command(name, argv))
        print("\n# Or add to ~/.codex/config.toml:")
        print(clients.codex_toml(name, argv))
    else:
        _print_json(clients.mcp_json(name, argv))
    return EXIT_OK


# ----------------------------------------------------------------- demo
def cmd_demo_run(args: argparse.Namespace) -> int:
    from .demo.scenario import run_demo

    return run_demo(keep=args.keep, verbose=not args.quiet)


def cmd_demo_setup(args: argparse.Namespace) -> int:
    from .demo.scenario import setup_demo

    return setup_demo(_home(args), pathlib.Path(args.workspace), agent=args.agent, ttl=args.ttl, name=args.name)


# --------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agenttrust",
        description="AgentTrust: signed, time-boxed, revocable permissions for AI agent MCP tool calls.",
    )
    p.add_argument("--version", action="version", version=f"agenttrust {__version__}")
    p.add_argument("--home", help="AgentTrust home directory (default: $AGENTTRUST_HOME or ~/.agenttrust)")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("init", help="create the local home, issuer key and state")
    s.add_argument("--principal", help="issuing principal name (default local:<user>@<host>)")
    s.add_argument(
        "--recover-revocations",
        action="store_true",
        help="replace a corrupt revocations.json; every mandate issued until now is revoked",
    )
    s.add_argument("--no-issuer-key", action="store_true", help="broker home: never hold an issuer private key")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("doctor", help="diagnose configuration, keys, mandates and logs")
    s.set_defaults(func=cmd_doctor)

    pol = sub.add_parser("policy", help="policy file helpers").add_subparsers(dest="sub", required=True)
    s = pol.add_parser("example", help="print an example policy file")
    s.add_argument("--agent", default="claude-code")
    s.add_argument("--server", default="demo-fs")
    s.set_defaults(func=cmd_policy_example)
    s = pol.add_parser("draft", help="draft a policy from a tools snapshot ('agenttrust tools ...')")
    s.add_argument("--tools", required=True, help="tools/list snapshot JSON")
    s.add_argument("--agent", default="claude-code")
    s.add_argument("--server", required=True)
    s.set_defaults(func=cmd_policy_draft)
    s = pol.add_parser("suggest", help="the mandate's policy plus rules for calls seen in observation mode")
    s.add_argument("--mandate", required=True, help="mandate id or file used with 'serve --observe'")
    s.set_defaults(func=cmd_policy_suggest)
    s = pol.add_parser("validate", help="validate a policy file")
    s.add_argument("policy")
    s.set_defaults(func=cmd_policy_validate)

    man = sub.add_parser("mandate", help="issue, list, inspect and revoke mandates").add_subparsers(
        dest="sub", required=True
    )
    s = man.add_parser("issue", help="sign a policy file into a time-boxed mandate")
    s.add_argument("policy", help="policy file (.json or .toml)")
    s.add_argument("--ttl", default="1h", help="validity, e.g. 30m, 2h, 1d (max 30d; default 1h)")
    s.add_argument("--audience", help="broker instance id the mandate is valid on (see 'agenttrust remote info')")
    s.add_argument("--pin-tools", help="tools/list snapshot (from 'agenttrust tools' or 'remote tools') to pin")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_mandate_issue)

    iss = sub.add_parser("issuer", help="trusted issuer keys and their scopes").add_subparsers(
        dest="sub", required=True
    )
    s = iss.add_parser("trust", help="trust a public key, limited to a scope")
    s.add_argument("public_key", help="PEM file (the issuer's keys/issuer_ed25519.pub)")
    s.add_argument("--principal", required=True, help="must equal the issuer's principal")
    s.add_argument("--agents", required=True, help="comma-separated agents it may grant to")
    s.add_argument("--servers", required=True, help="comma-separated server profiles it may grant on")
    s.add_argument("--max-ttl", default="8h")
    s.add_argument("--not-after", help="RFC 3339 time after which its mandates are refused")
    s.set_defaults(func=cmd_issuer_trust)

    rem = sub.add_parser("remote", help="one-shot broker operations over its socket").add_subparsers(
        dest="sub", required=True
    )
    s = rem.add_parser("info", help="show the broker instance id (the audience to sign for)")
    s.set_defaults(func=cmd_remote)
    s = rem.add_parser("tools", help="list a server's tool definitions (snapshot for --pin-tools)")
    s.add_argument("--server", required=True)
    s.set_defaults(func=cmd_remote)
    s = rem.add_parser("submit", help="hand a signed mandate to the broker")
    s.add_argument("mandate", help="mandate JSON file")
    s.set_defaults(func=cmd_remote)
    s = rem.add_parser("revoke", help="revoke on the broker (append-only)")
    s.add_argument("mandate_id", nargs="?")
    s.add_argument("--all", action="store_true", help="every mandate issued until now")
    s.set_defaults(func=cmd_remote)
    for s in rem.choices.values():
        s.add_argument("--socket", default=DEFAULT_SOCKET)
    s = man.add_parser("list", help="list mandates and their state")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_mandate_list)
    s = man.add_parser("inspect", help="show a mandate, its signature and state")
    s.add_argument("mandate", help="mandate id or file")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_mandate_inspect)
    s = man.add_parser("revoke", help="revoke a mandate")
    s.add_argument("mandate", nargs="?", help="mandate id or file")
    s.add_argument("--all", action="store_true", help="revoke every mandate issued until now")
    s.add_argument("--reason", default="")
    s.set_defaults(func=cmd_revoke)

    s = sub.add_parser("revoke", help="revoke a mandate (same as 'mandate revoke')")
    s.add_argument("mandate", nargs="?", help="mandate id or file")
    s.add_argument("--all", action="store_true", help="revoke every mandate issued until now")
    s.add_argument("--reason", default="")
    s.set_defaults(func=cmd_revoke)

    s = sub.add_parser("check", help="evaluate one proposed tool call (exit 0 allow, 3 deny, 2 invalid)")
    s.add_argument("--mandate", help="mandate id or file")
    s.add_argument("--agent", help="trusted agent identity")
    s.add_argument("--server", help="server profile name (v2)")
    s.add_argument("--session", help="session binding, if the mandate has one (v2)")
    s.add_argument("--tool", help="tool name (v2)")
    s.add_argument("--arguments", help="tool arguments as a JSON object (v2)")
    s.add_argument("--action", help="v1 action (deprecated)")
    s.add_argument("--resource", help="v1 resource (deprecated)")
    s.add_argument("--audit", help="decision log file (default: the home decision log; v1: optional)")
    s.set_defaults(func=cmd_check)

    srv = sub.add_parser("server", help="manage downstream MCP server profiles").add_subparsers(
        dest="sub", required=True
    )
    s = srv.add_parser("add", help="add or replace a profile: agenttrust server add NAME -- CMD ARGS...")
    s.add_argument("name")
    s.add_argument("--env", action="append", help="KEY=VALUE passed only to the downstream server")
    s.add_argument("--inherit-env", action="store_true", help="pass the full environment (default: minimal)")
    s.add_argument("--cwd")
    s.add_argument("--pin", action="append", help="file whose SHA-256 must match before every launch (repeatable)")
    s.set_defaults(func=cmd_server_add, server_command=[])  # the command comes after "--", see main()
    s = srv.add_parser("credentials", help="mint a short-lived credential per session (AWS STS, GitHub App)")
    s.add_argument("name")
    s.add_argument("spec", help="JSON credential spec, see docs/CREDENTIALS.md")
    s.set_defaults(func=cmd_server_credentials)
    s = srv.add_parser("list", help="list server profiles")
    s.set_defaults(func=cmd_server_list)

    s = sub.add_parser("serve", help="run the MCP enforcement proxy on stdio (launched by the MCP client)")
    s.add_argument("--server", required=True, help="downstream server profile name")
    s.add_argument("--agent", required=True, help="agent identity this proxy instance represents")
    s.add_argument("--mandate", help="mandate id or file (default: newest active mandate for agent+server)")
    s.add_argument("--session", help="session binding (only needed for session-bound mandates)")
    s.add_argument(
        "--observe",
        metavar="DURATION",
        help="observation mode, max 1h: let through calls the mandate does not plan, and log them for "
        "'policy suggest'. Explicit denies, bad paths, expiry and revocation are still enforced.",
    )
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("broker", help="run the isolated broker on a Unix socket (as a dedicated OS user)")
    s.add_argument("--socket", default=DEFAULT_SOCKET)
    s.set_defaults(func=cmd_broker)
    bsub = s.add_subparsers(dest="broker_cmd")
    b = bsub.add_parser("install", help="root: create users, key-less homes, systemd units; start (Linux)")
    b.add_argument("--agent-user", help="OS user the agent runs as")
    b.add_argument("--agent", default="claude-code")
    b.add_argument("--servers", help="comma-separated servers the agent may use")
    b.add_argument("--tools-writable", action="append", help="path the downstream servers may write")
    b.add_argument("--no-start", action="store_true", help="write everything, do not start (e.g. containers)")
    b.set_defaults(func=cmd_broker_install)
    b = bsub.add_parser("allow", help="root: map an OS user to an agent identity, or make it a revoker")
    b.add_argument("--user", required=True)
    b.add_argument("--agent", default="claude-code")
    b.add_argument("--servers", help="comma-separated")
    b.add_argument("--revoker", action="store_true", help="allow this user to revoke over the socket")
    b.set_defaults(func=cmd_broker_allow)
    b = bsub.add_parser("add-server", help="root: register a server on the tools host and the broker")
    b.add_argument("name")
    b.add_argument("--env", action="append", help="KEY=VALUE for the server (stays on the tools host)")
    b.add_argument("--pin", action="append", help="file whose SHA-256 must match before every launch")
    b.set_defaults(func=cmd_broker_add_server, server_command=[])

    s = sub.add_parser("host", help="run downstream servers as this (tools) user, for the broker only")
    s.add_argument("--socket", default=TOOLS_SOCKET)
    s.add_argument("--allow-user", action="append", help="user name or uid allowed to connect (the broker)")
    s.set_defaults(func=cmd_host)

    s = sub.add_parser("connect", help="stdio MCP shim to the broker (launched by the MCP client)")
    s.add_argument("--socket", default=DEFAULT_SOCKET)
    s.add_argument("--server", required=True, help="server profile on the broker")
    s.add_argument("--agent", help="select one of the identities mapped to your OS user")
    s.set_defaults(func=cmd_connect)

    s = sub.add_parser("tools", help="list a local server profile's tool definitions (snapshot for --pin-tools)")
    s.add_argument("--server", required=True)
    s.set_defaults(func=cmd_tools)

    s = sub.add_parser("log", help="show the local decision log")
    s.add_argument("-n", type=int, default=20, help="number of records (default 20)")
    s.add_argument("--tool")
    s.add_argument("--decision", choices=["allow", "deny"])
    s.add_argument("--json", action="store_true")
    s.add_argument("--file", help="log file (default: the home decision log)")
    s.add_argument("action", nargs="?", choices=["verify"], help="'verify' checks the hash chain")
    s.set_defaults(func=lambda a: cmd_log_verify(a) if a.action == "verify" else cmd_log(a))

    s = sub.add_parser("mcp-config", help="print MCP client configuration for the protected server")
    s.add_argument("--client", choices=["claude-code", "codex", "json"], default="claude-code")
    s.add_argument("--server", required=True)
    s.add_argument("--agent", required=True)
    s.add_argument("--mandate", help="pin a mandate id (default: newest active at start)")
    s.add_argument("--name", default="agenttrust", help="MCP server name shown to the client")
    s.set_defaults(func=cmd_mcp_config)

    demo = sub.add_parser("demo", help="demonstrations").add_subparsers(dest="sub", required=True)
    s = demo.add_parser("run", help="run the self-contained end-to-end demo in a temporary directory")
    s.add_argument("--keep", action="store_true", help="keep the temporary directory for inspection")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_demo_run)
    s = demo.add_parser("setup", help="create a synthetic workspace and mandate for use with Claude Code/Codex")
    s.add_argument("--workspace", default="agenttrust-demo-workspace")
    s.add_argument("--agent", default="claude-code")
    s.add_argument("--ttl", default="2h")
    s.add_argument("--name", default="agenttrust-demo", help="MCP server name to register")
    s.set_defaults(func=cmd_demo_setup)
    return p


def main(argv: list[str] | None = None) -> int:
    from .errors import AgentTrustError

    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    # `server add NAME [options] -- CMD ARGS`: split the server's command off before argparse, whose
    # handling of positionals around "--" differs between Python versions.
    server_command = None
    if "--" in argv:
        cut = argv.index("--")
        argv, server_command = argv[:cut], argv[cut + 1 :]
    args = parser.parse_args(argv)
    if server_command is not None:
        if args.func not in (cmd_server_add, cmd_broker_add_server):
            parser.error("'--' is only used by 'server add' and 'broker add-server' before the server command")
        args.server_command = server_command
    try:
        return args.func(args)
    except AgentTrustError as exc:
        _err(str(exc))
        return EXIT_INVALID if args.command == "check" else EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
