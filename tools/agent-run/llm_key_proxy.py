"""Local proxy that holds the LLM API key, so the agent process never does.

Usage (as a user the agent cannot inspect, e.g. agenttrust-tools):
    LLM_KEY_FILE=/path/0400/file python llm_key_proxy.py PORT    (or ANTHROPIC_API_KEY=... in the env)
Never pass the key on a command line: every local user can read other processes' arguments.
The agent then runs with ANTHROPIC_BASE_URL=http://127.0.0.1:PORT and a placeholder key.

Forwards /v1/messages* and /v1/models* to LLM_UPSTREAM (default https://api.anthropic.com; http://127.0.0.1 only for
tests), drops every client credential header, adds the real key, and streams the response back.
Logs method, path and status only. Anyone who can reach the port can spend on the key: the
provider's spend limit is the control for that, the point here is that the key cannot be stolen.
"""

import http.client
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = urllib.parse.urlsplit(os.environ.get("LLM_UPSTREAM", "https://api.anthropic.com"))
if not (UPSTREAM.scheme == "https" or (UPSTREAM.scheme == "http" and UPSTREAM.hostname == "127.0.0.1")):
    sys.exit("LLM_UPSTREAM must be https (or http://127.0.0.1 in tests)")
KEY = os.environ.pop("ANTHROPIC_API_KEY", "")
if not KEY and os.environ.get("LLM_KEY_FILE"):
    with open(os.environ["LLM_KEY_FILE"]) as f:
        KEY = f.read().strip()
if not KEY:
    sys.exit("no key: set LLM_KEY_FILE or ANTHROPIC_API_KEY")
# Request headers passed upstream; everything else (x-api-key, authorization, cookies...) is dropped.
FORWARD = {"content-type", "accept", "accept-encoding", "anthropic-version", "anthropic-beta", "user-agent"}
HOP_BY_HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "upgrade", "proxy-connection"}
MAX_BODY = 32 * 1024 * 1024
PATHS = ("/v1/messages", "/v1/models")  # what Claude Code needs; no files, batches or admin APIs


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        pass  # _log below: method, path and status only

    def _log(self, status: int) -> None:
        print(f"{self.command} {self.path.split('?')[0]} {status}", file=sys.stderr, flush=True)

    def _refuse(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()
        self._log(status)

    def _proxy(self) -> None:
        path = self.path
        allowed = any(path == p or path.startswith((p + "/", p + "?")) for p in PATHS)
        if not allowed or ".." in path or "\\" in path:
            return self._refuse(403)
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return self._refuse(411)
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > MAX_BODY:
            return self._refuse(413)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items() if k.lower() in FORWARD}
        headers["x-api-key"] = KEY
        cls = http.client.HTTPSConnection if UPSTREAM.scheme == "https" else http.client.HTTPConnection
        conn = cls(UPSTREAM.hostname, UPSTREAM.port, timeout=600)
        try:
            conn.request(self.command, path, body=body, headers=headers)
            resp = conn.getresponse()
        except OSError:
            conn.close()
            return self._refuse(502)
        try:
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP_BY_HOP:
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            while chunk := resp.read1(65536):  # streamed responses (SSE) pass through as they come
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self._log(resp.status)
        finally:
            conn.close()

    do_GET = do_POST = _proxy


def main() -> None:
    port = int(sys.argv[1])
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)  # port 0: the OS picks one (tests)
    print(f"llm key proxy on 127.0.0.1:{server.server_address[1]}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
