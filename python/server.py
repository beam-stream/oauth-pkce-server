import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import COOKIE

REQUEST_SECONDS = 10


def session_id_of(header):
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            return value
    return ""


# Serves handle(method, path, query, session_id), one thread per request.
def make_server(address, handle):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            # The whole request must arrive within REQUEST_SECONDS, however slowly a client sends it.
            self.deadline = threading.Timer(REQUEST_SECONDS, self.cut)
            self.deadline.daemon = True
            self.deadline.start()

        def cut(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            self.deadline.cancel()
            super().finish()

        def run(self, method):
            self.deadline.cancel()
            try:
                url = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(url.query))
                answer = handle(method, url.path, query, session_id_of(self.headers.get("Cookie")))
            except Exception:
                answer = {"status": 500, "html": "<p>Something went wrong.</p>"}
            body = b""
            if answer.get("html"):
                page = '<!doctype html><meta charset="utf-8"><title>BEAM sign-in</title>' + answer["html"]
                body = page.encode("utf-8")
            self.send_response(answer["status"])
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            if answer.get("location"):
                self.send_header("Location", answer["location"])
            if answer.get("cookie"):
                self.send_header("Set-Cookie", answer["cookie"])
            if body:
                self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.run("GET")

        def do_POST(self):
            self.run("POST")

        def log_message(self, format, *args):
            pass

    return ThreadingHTTPServer(address, Handler)
