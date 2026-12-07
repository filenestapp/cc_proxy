from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys

root = Path(sys.argv[1])
http = ThreadingHTTPServer(("127.0.0.1", 443), partial(SimpleHTTPRequestHandler, directory=root / "www"))
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root / "server.crt", root / "server.key")
http.socket = tls.wrap_socket(http.socket, server_side=True)
http.serve_forever()
