"""Synthetic response fixture for console.e2e.mjs only, on a fresh test machine."""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if self.path != "/v1/chat/completions" or not 0 < length <= 32768:
            self.send_error(400)
            return
        req = json.loads(self.rfile.read(length))
        assert req["model"] == "synthetic-test"
        body = json.loads(req["messages"][1]["content"])
        rows = [r for group in body.values() for r in group] if isinstance(body, dict) else body
        assert rows and all(set(r) == {"group", "severity", "specialist"} and r["group"] == "correlations" for r in rows)
        result = ["timeline", "incident"] if isinstance(body, dict) else {"goal": "network_review", "index": 0, "review": "sequence"}
        data = json.dumps({"choices": [{"message": {"content": json.dumps(result)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        print("review request validated", flush=True)


if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 8080), Fixture) as server:
        Path(sys.argv[1]).touch(exist_ok=False)
        server.serve_forever()
