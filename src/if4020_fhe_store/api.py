from __future__ import annotations

import json
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .catalog import DISCOUNTS, PRODUCTS
from .fhe import CKKSAdapter, PublicArtifacts
from .service import BalanceChangedError, StoreService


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
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 8 * 1024 * 1024:
                    raise ValueError("invalid request body size")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("expected a JSON object")
                user_id = body["user_id"]
                if not isinstance(user_id, str) or not user_id.strip():
                    raise ValueError("user_id is required")
                balance_tag = body.get("balance_fingerprint")
                if balance_tag is not None and not isinstance(balance_tag, str):
                    raise ValueError("balance_fingerprint must be a string")
                if self.path == "/activate":
                    initial_balance = (
                        body.get("initial_balance") if isinstance(service.fhe, CKKSAdapter) else body["initial_balance"]
                    )
                    if "initial_balance" in body and not isinstance(initial_balance, str):
                        raise ValueError("initial_balance must be a Base64 string")
                    result = service.activate(user_id, PublicArtifacts(**body["artifacts"]), initial_balance)
                elif self.path == "/batch-transact":
                    result = service.batch_transact(user_id, body["orders"], body["quantity_ciphertext"])
                elif self.path == "/topup":
                    balance = service.topup(user_id, body["amount_ciphertext"], balance_fingerprint=balance_tag)
                    result = {"user_id": user_id, "balance": balance}
                elif self.path == "/transact":
                    if isinstance(service.fhe, CKKSAdapter) and "price_ciphertext" in body:
                        result = service.transact(
                            user_id, body["price_ciphertext"], body["quantity_ciphertext"],
                            body.get("metadata_ciphertext", ""),
                        )
                    else:
                        result = service.purchase(
                            user_id, body["product_id"], body["discount_id"],
                            body["quantity_ciphertext"], body["metadata_ciphertext"],
                            balance_fingerprint=balance_tag,
                        )
                else:
                    self._json(404, {"error": "unknown endpoint"})
                    return
                self._json(200, result)
            except BalanceChangedError as exc:
                self._json(409, {"error": str(exc)})
            except (KeyError, TypeError, ValueError) as exc:
                self._json(400, {"error": str(exc)})

        def do_GET(self) -> None:
            try:
                parsed = urlparse(self.path)
                if parsed.path == "/catalog":
                    self._json(200, {
                        "products": {key: asdict(product) for key, product in PRODUCTS.items()},
                        "discounts": {key: asdict(discount) for key, discount in DISCOUNTS.items()},
                    })
                    return
                if parsed.path not in {"/balance", "/transactions"}:
                    self._json(404, {"error": "unknown endpoint"})
                    return
                user_id = parse_qs(parsed.query).get("user_id", [None])[0]
                if not user_id:
                    raise ValueError("user_id query parameter is required")
                if parsed.path == "/balance":
                    result = {"user_id": user_id, "balance": service.check_balance(user_id)}
                else:
                    result = {"transactions": service.get_transactions(user_id)}
                self._json(200, result)
            except (KeyError, ValueError) as exc:
                self._json(400, {"error": str(exc)})

        def log_message(self, *_args: Any) -> None: pass
    return Handler


def serve(service: StoreService, host: str = "127.0.0.1", port: int = 8000) -> None:
    ThreadingHTTPServer((host, port), create_handler(service)).serve_forever()

