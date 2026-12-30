"""Local stub of the Reede task-list endpoint, used only by release-dry-run.sh.

Usage: release-stub-server.py PORT_FILE
Binds 127.0.0.1 on an ephemeral port, writes the port to PORT_FILE, then serves
GET /api/v1/reede/tasks with one canned task. Requests must carry the expected
bearer token, otherwise the stub answers 401.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXPECTED_AUTH = "Bearer dry-run-token"
TASK_ID = "00000000-0000-0000-0000-00000000d1e5"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.headers.get("Authorization") != EXPECTED_AUTH:
            self.send_response(401)
            self.end_headers()
            return
        if not self.path.startswith("/api/v1/reede/tasks"):
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps([{"task_id": TASK_ID, "agent_id": "dry-run", "state": "Succeeded"}]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        handle.write(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()
