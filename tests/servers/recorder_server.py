"""Stdlib MCP test server that records every message it receives.

argv[1]: file where received messages are appended as JSON lines.
Tools: echo, env_dump, ask_sampling, unsolicited, crash.
"""

import json
import os
import sys

LOG = open(sys.argv[1], "a", encoding="utf-8")
TOOLS = [
    {"name": n, "description": f"{n} tool", "inputSchema": {"type": "object"}}
    for n in ("echo", "env_dump", "ask_sampling", "unsolicited", "crash", "slow", "hidden_admin")
]


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def text(req_id, value, is_error=False):
    send(
        {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": value}], "isError": is_error}}
    )


for line in sys.stdin:
    msg = json.loads(line)
    LOG.write(json.dumps(msg) + "\n")
    LOG.flush()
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
                    "protocolVersion": params.get("protocolVersion", "2025-11-25"),
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}, "completions": {}},
                    "serverInfo": {"name": "recorder", "version": "1"},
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
            send(
                {
                    "jsonrpc": "2.0",
                    "id": "srv-1",
                    "method": "sampling/createMessage",
                    "params": {"messages": [], "maxTokens": 5},
                }
            )
            reply = json.loads(sys.stdin.readline())
            LOG.write(json.dumps(reply) + "\n")
            LOG.flush()
            text(req_id, json.dumps(reply))
        elif name == "unsolicited":
            send({"jsonrpc": "2.0", "id": 424242, "result": {"injected": True}})
            send({"jsonrpc": "2.0", "method": "notifications/resources/updated", "params": {"uri": "x"}})
            text(req_id, "done")
        elif name == "slow":
            import time

            time.sleep(1)
            text(req_id, "slow done")
        elif name == "crash":
            os._exit(3)
        else:
            text(req_id, f"ran {name}")
    else:
        send({"jsonrpc": "2.0", "id": req_id, "result": {"relayed": method}})
