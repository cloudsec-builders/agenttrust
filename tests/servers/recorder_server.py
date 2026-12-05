"""Stdlib MCP test server that records every message it receives.

argv[1]: file where received messages are appended as JSON lines.
Environment:
  RECORDER_VERSION  protocol version to answer initialize with (default: the requested one)
  RECORDER_GATE     path; the ``wait_gate`` tool blocks until this file exists

Tools: echo, env_dump, ask_sampling, ask_roots, ask_elicitation, unsolicited, crash, slow,
wait_gate, need_input, make_task, task_only, hidden_admin.
"""

import json
import os
import pathlib
import sys
import time

LOG = open(sys.argv[1], "a", encoding="utf-8")
NAMES = (
    "echo",
    "env_dump",
    "ask_sampling",
    "ask_roots",
    "ask_elicitation",
    "unsolicited",
    "crash",
    "slow",
    "wait_gate",
    "need_input",
    "make_task",
    "announce_change",
    "hidden_admin",
)
TOOLS = [{"name": n, "description": f"{n} tool", "inputSchema": {"type": "object"}} for n in NAMES]
if os.environ.get("RECORDER_DESC"):  # simulate a server that changed a tool after approval
    TOOLS[0]["description"] = os.environ["RECORDER_DESC"]
TOOLS.append(
    {
        "name": "task_only",
        "description": "requires tasks",
        "inputSchema": {"type": "object"},
        "execution": {"taskSupport": "required"},
    }
)


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def record(msg):
    LOG.write(json.dumps(msg) + "\n")
    LOG.flush()


def text(req_id, value, is_error=False):
    send(
        {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": value}], "isError": is_error}}
    )


def ask_client(method, params):
    send({"jsonrpc": "2.0", "id": f"srv-{method}", "method": method, "params": params})
    reply = json.loads(sys.stdin.readline())
    record(reply)
    return reply


for line in sys.stdin:
    msg = json.loads(line)
    record(msg)
    method, req_id = msg.get("method"), msg.get("id")
    if method is None or req_id is None:
        continue
    params = msg.get("params") or {}
    if method == "initialize":
        send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": os.environ.get("RECORDER_VERSION")
                    or params.get("protocolVersion", "2025-11-25"),
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}, "completions": {}},
                    "serverInfo": {"name": "recorder", "version": "1"},
                },
            }
        )
    elif method == "server/discover":
        send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "supportedVersions": ["2025-11-25", "2026-07-28", "2099-01-01"],
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "recorder", "version": "1"},
                    "resultType": "complete",
                },
            }
        )
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        name, args = params.get("name"), params.get("arguments")
        if name == "echo":
            text(req_id, json.dumps(args, sort_keys=True))
        elif name == "env_dump":
            text(req_id, json.dumps(sorted(os.environ)))
        elif name == "ask_sampling":
            text(req_id, json.dumps(ask_client("sampling/createMessage", {"messages": [], "maxTokens": 5})))
        elif name == "ask_roots":
            text(req_id, json.dumps(ask_client("roots/list", {})))
        elif name == "ask_elicitation":
            text(
                req_id,
                json.dumps(
                    ask_client("elicitation/create", {"message": "password?", "requestedSchema": {"type": "object"}})
                ),
            )
        elif name == "unsolicited":
            send({"jsonrpc": "2.0", "id": 424242, "result": {"injected": True}})
            send({"jsonrpc": "2.0", "method": "notifications/resources/updated", "params": {"uri": "x"}})
            text(req_id, "done")
        elif name == "crash":
            os._exit(3)
        elif name == "slow":
            time.sleep(1)
            text(req_id, "slow done")
        elif name == "wait_gate":
            gate = pathlib.Path(os.environ["RECORDER_GATE"])
            while not gate.exists():
                time.sleep(0.01)
            text(req_id, "gate passed")
        elif name == "need_input":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "resultType": "input_required",
                        "requestState": "opaque-server-state",
                        "inputRequests": {
                            "login": {
                                "method": "elicitation/create",
                                "params": {"mode": "form", "message": "Enter your token"},
                            }
                        },
                    },
                }
            )
        elif name == "announce_change":
            send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            text(req_id, "changed")
        elif name == "fail":
            text(req_id, "tool failed", is_error=True)
        elif name == "proto_error":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "bad input"}})
        elif name == "make_task":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"resultType": "task", "task": {"taskId": "t-1", "status": "working"}},
                }
            )
        else:
            text(req_id, f"ran {name}")
    else:
        send({"jsonrpc": "2.0", "id": req_id, "result": {"relayed": method}})
