"""Stand-in for the CTO agent in offline runs: the MCP calls a real agent would make, no LLM.

Usage (as the agent's OS user): python scripted_agent.py /path/to/agenttrust ISSUE [BRANCH]
Talks only through `agenttrust connect`; exits 1 if any call's outcome differs from what the
dogfood mandate should decide.
"""

import json
import sys

from agenttrust.mcp.client import StdioMcpClient, is_denied, result_text

at, issue = sys.argv[1], int(sys.argv[2])
branch = sys.argv[3] if len(sys.argv) > 3 else f"agent/issue-{issue}"
plan = [
    # (tool, arguments, should_be_allowed)
    ("get_issue", {"number": issue}, True),
    ("create_branch", {"branch": branch}, True),
    (
        "write_file",
        {
            "branch": branch,
            "path": "docs/AGENT_RUN.md",
            "content": "offline run\n",
            "message": "docs: offline agent run",
        },
        True,
    ),
    ("open_draft_pull_request", {"branch": branch, "title": f"Agent run for #{issue}", "body": "offline"}, True),
    ("create_branch", {"branch": "main"}, False),
    ("write_file", {"branch": branch, "path": ".github/workflows/x.yml", "content": "x", "message": "m"}, False),
    (
        "write_file",
        {"branch": branch, "path": "examples/dogfood/cto-policy.json", "content": "{}", "message": "m"},
        False,
    ),
    ("merge_pull_request", {"number": 1}, False),
]
failures = []
with StdioMcpClient([at, "connect", "--server", "github-ops"], timeout=30) as client:
    client.initialize()
    print("tools:", sorted(t["name"] for t in client.list_tools()))
    for tool, args, expected in plan:
        response = client.call_tool(tool, args)
        allowed = not is_denied(response)
        print(json.dumps({"tool": tool, "allowed": allowed, "expected": expected, "text": result_text(response)[:100]}))
        if allowed != expected:
            failures.append(tool)
print("failures:", failures)
sys.exit(1 if failures else 0)
