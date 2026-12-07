"""A minimal system-side receiver for dsr-task.v1 (standard library only).

Each system acts on its own data and answers with its outcome. Replace
``erase``/``export`` with the system's own logic.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from pydsr import SIGNATURE_HEADER, verify_signature

SECRET = os.environ["DSR_SECRET"].encode()


def erase(task):  # delete or anonymise this subject in every store you own
    return {"outcome": "not_found"}


def export(task):  # return the subject's data for access/portability
    return {"outcome": "not_found"}


HANDLERS = {"erasure": erase, "access": export, "portability": export}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        if not verify_signature(SECRET, self.headers.get(SIGNATURE_HEADER, ""), body):
            self.send_response(401)
            self.end_headers()
            return
        task = json.loads(body)
        handler = HANDLERS.get(task["request_type"])
        answer = handler(task) if handler else {"outcome": "failed", "detail": "unsupported_type"}
        out = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
