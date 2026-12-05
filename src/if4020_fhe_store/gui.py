from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .client import StoreClient


def create_handler(client: StoreClient):
    page = Path(__file__).with_name("index.html").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def _local_request(self) -> bool:
            port = self.server.server_port
            hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            host = self.headers.get("Host")
            return host in hosts and self.headers.get("Origin", f"http://{host}") == f"http://{host}"
        def _send(self, status: int, content_type: str, data: bytes, filename: str | None = None) -> None:

            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status: int, payload: dict) -> None:
            self._send(status, "application/json; charset=utf-8", json.dumps(payload).encode())

        def do_GET(self) -> None:
            if not self._local_request():
                self._json(403, {"error": "Buka GUI dari alamat lokal."})
                return
            if self.path == "/":
                self._send(200, "text/html; charset=utf-8", page)
            elif self.path == "/catalog":
                try:
                    self._json(200, client.catalog())
                except ValueError as exc:
                    self._json(502, {"error": str(exc)})
            else:
                self._json(404, {"error": "Halaman tidak ditemukan."})

        def do_POST(self) -> None:
            if not self._local_request():
                self._json(403, {"error": "Buka GUI dari alamat lokal."})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if self.headers.get_content_type() != "application/json" or not 0 < size <= 8 * 1024 * 1024:
                    raise ValueError("Format permintaan tidak valid.")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("Format permintaan tidak valid.")
                user_id = body["user_id"]
                match self.path:
                    case "/activate":
                        result = client.activate(user_id, body["profile"])
                    case "/balance":
                        result = client.check_balance(user_id)
                    case "/topup":
                        result = client.topup(user_id, body["amount"])
                    case "/transact":
                        result = client.transact(user_id, body["product_id"], body["quantity"], body["discount_id"])
                    case "/history":
                        result = {"transactions": client.history(user_id)}
                    case "/export-keys":
                        data = client.export_keys(user_id)
                        self._send(200, "application/json", data, "if4020-keys.json")
                        return
                    case "/import-keys":
                        client.import_keys(user_id, body["keys"].encode())
                        result = {"imported": True}
                    case _:
                        self._json(404, {"error": "Layanan tidak ditemukan."})
                        return
                self._json(200, result)
            except (AttributeError, KeyError, TypeError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
            except OSError:
                self._json(500, {"error": "Penyimpanan kunci lokal tidak dapat diakses."})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="IF4020 local store client")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--server", default="http://127.0.0.1:8000")
    parser.add_argument("--key-dir", type=Path, default=Path.home() / ".local/share/if4020-fhe-store/keys")
    args = parser.parse_args()
    client = StoreClient(args.server, args.key_dir)
    with ThreadingHTTPServer(("127.0.0.1", args.port), create_handler(client)) as server:
        print(f"GUI tersedia di http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()
