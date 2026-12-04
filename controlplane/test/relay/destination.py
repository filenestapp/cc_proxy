"""A controlled application destination and REALITY handshake origin inside the relay lab.

It answers with the source address it sees and logs one JSON line per request ({"src", "path"}), so the acceptance
run can read the destination's own observation independently of the client's response.
"""

import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        route = self.path.split("?", 1)[0]
        body = b"x" * 262144 if route == "/large" else self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(json.dumps({"src": self.client_address[0], "path": self.path}), flush=True)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    subprocess.Popen(
        [
            "openssl",
            "s_server",
            "-quiet",
            "-www",
            "-tls1_3",
            "-accept",
            "9443",
            "-cert",
            "/tls/handshake.test.pem",
            "-key",
            "/tls/handshake.test.key",
        ]
    )
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
