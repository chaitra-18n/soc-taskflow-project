"""Tiny stand-in for the n8n webhook (for tests / demos without n8n installed).

    python scripts/mock_n8n.py            # listens on 127.0.0.1:5678, path /webhook/soc-critical-alert

Received payloads are printed and appended to scripts/mock_n8n_received.jsonl.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

OUT = Path(__file__).with_name("mock_n8n_received.jsonl")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok = self.path.startswith("/webhook/")
        if ok:
            OUT.open("a", encoding="utf-8").write(body.decode() + "\n")
            data = json.loads(body)
            print(f"[mock-n8n] {data.get('severity')} {data.get('threat_category')} from {data.get('source_ip')}", flush=True)
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"message":"Workflow was started"}' if ok else b'{"message":"not found"}')

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5678
    print(f"[mock-n8n] listening on 127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
