#!/usr/bin/env python3
"""A tiny HTTPS server for mitm-test's `tls` mode (TLS through the console's
ssl service). Every GET gets a short page; a large one with ?size=N, to move
data through the bridge both ways; ?delay=S waits S seconds first (a TLS read
that blocks for a while).

  tls-server.py <cert.pem> <key.pem> [port]   (default port 8443)

A self-signed certificate is enough (the test doesn't check it):
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=test \\
      -keyout key.pem -out cert.pem
"""
import http.server, ssl, sys, time, urllib.parse


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        size = int(q.get("size", ["0"])[0])
        time.sleep(float(q.get("delay", ["0"])[0]))
        body = b"hello from tls-server\n" + b"x" * size
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


cert, key = sys.argv[1], sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else 8443
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(f"https on {port}", flush=True)
srv.serve_forever()
