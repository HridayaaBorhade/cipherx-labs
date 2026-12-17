"""Dependency-free local dashboard server."""

from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .analyzer import (
    MAX_EMAIL_LENGTH,
    MAX_REPORT_LENGTH,
    MAX_URL_LENGTH,
    AnalysisError,
    analyze,
)

_WEB_DIR = Path(__file__).with_name("web")
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
_MAX_BODY = 64 * 1024
_LOGGER = logging.getLogger("cipherx.server")


class _Handler(BaseHTTPRequestHandler):
    server_version = "CipherXLabs/0.1"
    sys_version = ""

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            (
                "default-src 'self'; object-src 'none'; base-uri 'none'; "
                "frame-ancestors 'none'"
            ),
        )
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        super().end_headers()

    def do_GET(self) -> None:
        path = self.path.partition("?")[0]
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
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path.partition("?")[0] != "/api/analyze":
            self.send_error(404)
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json."})
            return
        origin = self.headers.get("Origin")
        if origin is not None and not self._is_same_origin(origin):
            self._send_json(403, {"error": "Cross-origin requests are not allowed."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid content length."})
            return
        if length < 1 or length > _MAX_BODY:
            self._send_json(
                413,
                {"error": "Request body must be between 1 byte and 64 KiB."},
            )
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise AnalysisError("Request body must be a JSON object.")
            if not isinstance(payload.get("type"), str):
                raise AnalysisError("Analysis type must be text.")
            if not isinstance(payload.get("input"), str):
                raise AnalysisError("Analysis input must be text.")
            limits = {
                "url": MAX_URL_LENGTH,
                "email": MAX_EMAIL_LENGTH,
                "vulnerability": MAX_REPORT_LENGTH,
                "vulnerabilities": MAX_REPORT_LENGTH,
            }
            input_limit = limits.get(payload["type"].strip().casefold())
            if input_limit is None:
                raise AnalysisError("Type must be url, email, or vulnerability.")
            if len(payload["input"]) > input_limit:
                raise AnalysisError(f"Input must not exceed {input_limit} characters.")
            result = analyze(payload.get("type"), payload.get("input"))
        except (
            json.JSONDecodeError,
            UnicodeDecodeError,
            RecursionError,
            AnalysisError,
        ) as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, result)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _is_same_origin(self, origin: str) -> bool:
        try:
            parsed_origin = urlsplit(origin)
            host = self.headers.get("Host", "")
            return (
                parsed_origin.scheme == "http"
                and parsed_origin.netloc == host
                and not parsed_origin.username
                and not parsed_origin.password
                and not parsed_origin.path
                and not parsed_origin.query
                and not parsed_origin.fragment
            )
        except ValueError:
            return False

    def log_message(self, format: str, *args: object) -> None:
        route = self.path.partition("?")[0]
        if route not in {*_ASSETS, "/api/health", "/api/analyze"}:
            route = "unknown"
        _LOGGER.info(
            "http_request method=%s route=%s",
            self.command,
            route,
        )


def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("Port must be between 0 and 65535.")
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if host not in {"127.0.0.1", "localhost", "::1"}:
        _LOGGER.warning(
            "binding_to_non_loopback host=%r",
            host,
        )
    server = ThreadingHTTPServer((host, port), _Handler)
    _LOGGER.info(
        "dashboard_started host=%s port=%s",
        host,
        server.server_port,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _LOGGER.info("dashboard_stopping")
    finally:
        server.server_close()
