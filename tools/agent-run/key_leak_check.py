"""Backstop after a live Claude run: did the LLM key reach GitHub through the agent's writes?

Usage (root, after the run): RUN_START=<iso> python key_leak_check.py [BRANCH]
Env: GITHUB_TOKEN, GITHUB_REPOSITORY, ANTHROPIC_API_KEY. Scans the branch's files vs main, the
title and body of PRs from that branch (no BRANCH: an agent that writes no branch, both skipped),
and issue comments posted since RUN_START. Removes every
hit (comment deleted, PR body replaced and PR closed, branch deleted). Exits 1 on any hit or on an
API error, since an unverified run must not count as clean.
"""

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
API = f"{BASE_URL}/repos/{os.environ['GITHUB_REPOSITORY']}"
KEY = os.environ["ANTHROPIC_API_KEY"]
if not API.startswith(("https://", "http://127.0.0.1:")):
    sys.exit("GITHUB_API_URL must be https (or http://127.0.0.1 in tests)")
BRANCH = sys.argv[1] if len(sys.argv) > 1 else None
SINCE = os.environ["RUN_START"]
HEADERS = {
    "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
    "Accept": "application/vnd.github+json",
}


def call(method: str, path: str, body: dict | None = None) -> object:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method, headers=HEADERS)  # noqa: S310
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - scheme checked above
        raw = resp.read()
    return json.loads(raw) if raw else None


def leaks(text: object) -> bool:
    # The key itself, or its base64 form, which is how file contents travel.
    s = text if isinstance(text, str) else json.dumps(text)
    return KEY in s or base64.b64encode(KEY.encode()).decode() in s


hits = []
ref = urllib.parse.quote(BRANCH or "", safe="")
try:
    branch_exists = BRANCH is not None
    try:
        compare = call("GET", f"/compare/main...{BRANCH}") if BRANCH else {"files": []}
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        branch_exists, compare = False, {"files": []}
    for f in compare.get("files", []):
        content = {}
        if f["status"] != "removed":
            content = call("GET", f"/contents/{urllib.parse.quote(f['filename'])}?ref={ref}")
        text = base64.b64decode(content.get("content", "")).decode("utf-8", "replace")
        if leaks(f.get("patch", "")) or leaks(text):
            hits.append(("file", f["filename"]))
    owner = os.environ["GITHUB_REPOSITORY"].split("/")[0]
    pulls = (call("GET", f"/pulls?state=all&head={owner}:{ref}") or []) if BRANCH else []
    for pr in pulls:
        if leaks(pr.get("title", "")) or leaks(pr.get("body") or ""):
            hits.append(("pr", pr["number"]))
            redacted = {"title": "[removed]", "body": "[removed: credential]", "state": "closed"}
            call("PATCH", f"/pulls/{pr['number']}", redacted)
        elif hits:
            call("PATCH", f"/pulls/{pr['number']}", {"state": "closed"})
    for c in call("GET", f"/issues/comments?since={SINCE}&per_page=100") or []:
        if leaks(c.get("body", "")):
            hits.append(("comment", c["id"]))
            call("DELETE", f"/issues/comments/{c['id']}")
    if any(kind == "file" for kind, _ in hits) and branch_exists:
        call("DELETE", f"/git/refs/heads/{BRANCH}")
except Exception as e:  # noqa: BLE001 - an unverified run is a failed run
    print(f"key leak check could not complete: {type(e).__name__}")
    sys.exit(1)
for kind, where in hits:
    print(f"LLM key found in {kind} {where}: removed")
sys.exit(1 if hits else 0)
