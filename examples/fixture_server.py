"""Deliberately vulnerable local test page for trying the scanner safely.

Reflects ?q= unescaped, sends no security headers and reflects Origin with
credentials. Binds to 127.0.0.1 only. Run: python examples/fixture_server.py
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        body = f"<html><body><h1>Search</h1><p>Results for {q}</p></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        o = self.headers.get("Origin")
        if o:
            self.send_header("Access-Control-Allow-Origin", o)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "session=test123; Path=/")
        self.end_headers(); self.wfile.write(body)
HTTPServer(("127.0.0.1", 8088), H).serve_forever()
