"""AgentTrust Free: local, deterministic, fail-closed mandate evaluation."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import uuid

UTC = dt.timezone.utc

class PolicyError(ValueError):
    """Malformed mandate or request."""


def parse_time(value: str) -> dt.datetime:
    if not isinstance(value, str):
        raise PolicyError("expires_at must be an RFC3339 timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PolicyError("Invalid expires_at timestamp") from exc
    if parsed.tzinfo is None:
        raise PolicyError("expires_at must include a timezone")
    return parsed.astimezone(UTC)


def validate(mandate: dict) -> None:
    if not isinstance(mandate, dict):
        raise PolicyError("Mandate must be an object")
    if mandate.get("version") != 1:
        raise PolicyError("Unsupported mandate version")
    if not isinstance(mandate.get("mandate_id"), str) or not mandate["mandate_id"].strip():
        raise PolicyError("mandate_id required")
    if not isinstance(mandate.get("agent_id"), str) or not mandate["agent_id"].strip():
        raise PolicyError("agent_id required")
    parse_time(mandate.get("expires_at"))
    rules = mandate.get("rules")
    if not isinstance(rules, list) or not rules:
        raise PolicyError("Nonempty rules array required")
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"action", "resource", "effect"}:
            raise PolicyError("Each rule requires exactly action, resource and effect")
        if rule["effect"] not in ("allow", "deny"):
            raise PolicyError("Rule effect must be allow or deny")
        if any(not isinstance(rule[k], str) or not rule[k].strip() for k in ("action", "resource")):
            raise PolicyError("Action and resource must be nonempty strings")
        if "*" in rule["action"] or "*" in rule["resource"]:
            raise PolicyError("Wildcards are not supported in v0")


def decide(mandate: dict, agent_id: str, action: str, resource: str,
           now: dt.datetime | None = None) -> dict:
    """Only exact matches allow. Explicit denies override allows."""
    validate(mandate)
    if not all(isinstance(s, str) and s.strip() for s in (agent_id, action, resource)):
        raise PolicyError("agent_id, action and resource required")
    now = now or dt.datetime.now(UTC)
    if now.tzinfo is None:
        raise PolicyError("now must be timezone aware")
    if now.astimezone(UTC) >= parse_time(mandate["expires_at"]):
        return {"decision": "deny", "reason": "expired"}
    if agent_id != mandate["agent_id"]:
        return {"decision": "deny", "reason": "agent_mismatch"}
    matches = [r["effect"] for r in mandate["rules"]
               if r["action"] == action and r["resource"] == resource]
    if "deny" in matches:
        return {"decision": "deny", "reason": "explicit_deny"}
    if "allow" in matches:
        return {"decision": "allow", "reason": "explicit_allow"}
    return {"decision": "deny", "reason": "default_deny"}


def append_audit(path: pathlib.Path, event: dict) -> None:
    """Local append-only-by-convention JSONL; NOT tamper resistant."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "a", encoding="utf-8") as file:
            file.write(json.dumps(event, sort_keys=True) + "\n")
    except BaseException:
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentTrust Free local mandate checker")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="Evaluate one proposed agent action")
    check.add_argument("--mandate", required=True, type=pathlib.Path)
    check.add_argument("--agent", required=True)
    check.add_argument("--action", required=True)
    check.add_argument("--resource", required=True)
    check.add_argument("--audit", type=pathlib.Path,
                       help="Optional local JSONL decision journal")
    args = parser.parse_args(argv)
    try:
        mandate = json.loads(args.mandate.read_text(encoding="utf-8"))
        result = decide(mandate, args.agent, args.action, args.resource)
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": dt.datetime.now(UTC).isoformat(),
            "mandate_id": mandate["mandate_id"],
            "agent_id": args.agent,
            "action": args.action,
            "resource": args.resource,
            **result,
        }
        if args.audit:
            append_audit(args.audit, event)
        print(json.dumps(event, sort_keys=True))
        return 0 if result["decision"] == "allow" else 3
    except (OSError, ValueError, TypeError, KeyError) as exc:
        # Treat parsing/audit failure as a denied action, never an allow.
        print(json.dumps({"decision": "deny", "reason": "invalid_input_or_audit_error",
                          "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
