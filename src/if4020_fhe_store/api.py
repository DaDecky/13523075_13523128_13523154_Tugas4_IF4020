from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .fhe import PublicArtifacts
from .service import StoreService


def create_handler(service: StoreService):
    class Handler(BaseHTTPRequestHandler):
        def _json(self, status: int, payload: Any) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                user_id = body["user_id"]
                if self.path == "/activate":
                    result = service.activate(user_id, PublicArtifacts(**body["artifacts"]))
                elif self.path == "/topup":
                    result = {"balance": service.topup(user_id, body["amount_ciphertext"])}
                elif self.path == "/transact":
                    result = service.transact(
                        user_id,
                        body["price_ciphertext"],
                        body["quantity_ciphertext"],
                        body.get("metadata_ciphertext", ""),
                    )
                else:
                    self._json(404, {"error": "unknown endpoint"})
                    return
                self._json(200, result)
            except (KeyError, ValueError) as exc:
                self._json(400, {"error": str(exc)})

        def do_GET(self) -> None:
            try:
                parsed = urlparse(self.path)
                if parsed.path not in {"/balance", "/transactions"}:
                    self._json(404, {"error": "unknown endpoint"})
                    return
                user_id = parse_qs(parsed.query).get("user_id", [None])[0]
                if not user_id:
                    raise ValueError("user_id query parameter is required")
                if parsed.path == "/balance":
                    result = {"balance": service.check_balance(user_id)}
                else:
                    result = {"transactions": service.get_transactions(user_id)}
                self._json(200, result)
            except (KeyError, ValueError) as exc:
                self._json(400, {"error": str(exc)})

        def log_message(self, *_args: Any) -> None: pass
    return Handler


def serve(service: StoreService, host: str = "127.0.0.1", port: int = 8000) -> None:
    ThreadingHTTPServer((host, port), create_handler(service)).serve_forever()

