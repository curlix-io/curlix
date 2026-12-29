#!/usr/bin/env python3
"""Demo upstream API for the Curlix HTTP listener example.

A tiny customers REST API returning synthetic PII, so masking, safety rules,
and held writes are visible end to end. Standard library only.

Run:  python3 demo_api.py            # listens on 127.0.0.1:18081
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

CUSTOMERS = [
    {"id": 1, "name": "Ada Lovelace", "email": "ada@example.com",
     "ssn": "123-45-6789", "phone": "415-555-0132"},
]


class Handler(BaseHTTPRequestHandler):
    def _json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        print(f"GET {self.path} identity={self.headers.get('X-Curlix-Agent-Identity')}")
        if self.path == "/customers":
            self._json(200, {"customers": CUSTOMERS})
        elif self.path == "/admin/keys":
            self._json(200, {"keys": ["demo-secret-key"]})
        else:
            self._json(404, {"error": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        print(f"POST {self.path} identity={self.headers.get('X-Curlix-Agent-Identity')} "
              f"approval={self.headers.get('X-Curlix-Approval-Id')}")
        if self.path == "/customers":
            customer = {"id": len(CUSTOMERS) + 1, **payload}
            CUSTOMERS.append(customer)
            self._json(201, customer)
        else:
            self._json(404, {"error": "not_found"})

    def log_message(self, *args):  # keep stdout to the prints above
        pass


if __name__ == "__main__":
    print("demo api on http://127.0.0.1:18081")
    HTTPServer(("127.0.0.1", 18081), Handler).serve_forever()
