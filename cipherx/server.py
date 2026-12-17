"""Dependency-free local dashboard server."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .analyzer import AnalysisError, analyze

_WEB_DIR = Path(__file__).with_name("web")
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
_MAX_BODY = 64 * 1024


class _Handler(BaseHTTPRequestHandler):
    server_version = "CipherXLabs/0.1"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/health":
            self._send_json(200, {"status": "ok"})
            return
        asset = _ASSETS.get(path)
        if asset is None:
            self.send_error(404)
            return
        name, content_type = asset
        body = (_WEB_DIR / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/analyze":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid content length."})
            return
        if length < 1 or length > _MAX_BODY:
            self._send_json(413, {"error": "Request body must be between 1 byte and 64 KiB."})
            return
        try:
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise AnalysisError("Request body must be a JSON object.")
            result = analyze(payload.get("type"), payload.get("input"))
        except (json.JSONDecodeError, UnicodeDecodeError, AnalysisError) as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, result)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        print(f"[cipherx] {self.address_string()} - {format % args}")


def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    if not 0 <= port <= 65535:
        raise ValueError("Port must be between 0 and 65535.")
    server = ThreadingHTTPServer((host, port), _Handler)
    print(f"CipherX Labs dashboard: http://{host}:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping CipherX Labs.")
    finally:
        server.server_close()
