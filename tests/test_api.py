import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from http.server import ThreadingHTTPServer

from if4020_fhe_store import CKKSAdapter
from if4020_fhe_store.api import create_handler
from if4020_fhe_store.service import StoreService


class ApiSeamTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.adapter = CKKSAdapter()
        self.artifacts, self.secret = self.adapter.generate_public_artifacts()
        self.service = StoreService(Path(self.directory.name) / "store.sqlite3", self.adapter)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(self.service))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.directory.cleanup()

    def request(self, method, path, payload=None):
        connection = http.client.HTTPConnection(*self.server.server_address)
        body = json.dumps(payload) if payload is not None else None
        connection.request(method, path, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        result = json.loads(response.read())
        connection.close()
        return response.status, result

    def ciphertext(self, value):
        return self.adapter.serialize(self.adapter.encrypt(value, self.artifacts.public_key))

    def test_activate_and_transact_through_http(self):
        status, _ = self.request(
            "POST",
            "/activate",
            {"user_id": "alice", "artifacts": self.artifacts.__dict__},
        )
        self.assertEqual(status, 200)

        status, _ = self.request("POST", "/topup", {"user_id": "alice", "amount_ciphertext": self.ciphertext(100)})
        self.assertEqual(status, 200)

        status, transaction = self.request(
            "POST",
            "/transact",
            {
                "user_id": "alice",
                "price_ciphertext": self.ciphertext(7),
                "quantity_ciphertext": self.ciphertext(3),
            },
        )
        self.assertEqual(status, 200)
        balance = self.adapter.decrypt(
            self.adapter.deserialize(transaction["balance"]), self.secret, self.artifacts.public_key
        )
        self.assertEqual(balance, 79)

        status, response = self.request("GET", "/balance?user_id=alice")
        self.assertEqual(status, 200)
        self.assertEqual(response["balance"], transaction["balance"])


if __name__ == "__main__":
    unittest.main()
