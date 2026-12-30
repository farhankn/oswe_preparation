#!/usr/bin/env python3
"""Callback listener for XSS / CSRF / XXE practice in your own lab.

Serves ./payloads (e.g. your .js or .dtd files) and prints every request,
including POST bodies.

Usage: python3 callback_server.py [port]
"""
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Handler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        print(self.rfile.read(length).decode(errors="replace"), flush=True)
        self.send_response(204)
        self.end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    handler = partial(Handler, directory="payloads")
    print(f"Listening on 0.0.0.0:{port}, serving ./payloads")
    ThreadingHTTPServer(("0.0.0.0", port), handler).serve_forever()
