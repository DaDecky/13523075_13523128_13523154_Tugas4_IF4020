import json
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from if4020_fhe_store.api import create_handler as api_handler
from if4020_fhe_store.client import KeyBundle, StoreClient
from if4020_fhe_store.gui import create_handler as gui_handler
from if4020_fhe_store.service import StoreService
from if4020_fhe_store.tenseal_backend import TenSEALAdapter


@contextmanager
def run_http(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def request(url, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    with urlopen(Request(url, data, {"Content-Type": "application/json"}), timeout=10) as response:
        return response.read()


class NativeClientTests(unittest.TestCase):
    def test_import_recovers_an_account_after_duplicate_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = StoreService(root / "store.db", TenSEALAdapter())
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "original")
                client.activate("alice", "balanced")
                client.topup("alice", 1_000)
                backup = client.export_keys("alice")

                fresh_client = StoreClient(api, root / "fresh")
                with self.assertRaisesRegex(ValueError, "account already exists"):
                    fresh_client.activate("alice", "balanced")
                conflicting_backup = fresh_client.export_keys("alice")

                with self.assertRaisesRegex(ValueError, "Kunci impor harus cocok"):
                    client.import_keys("alice", conflicting_backup)
                self.assertEqual(client.export_keys("alice"), backup)

                fresh_client.import_keys("alice", backup)
                self.assertAlmostEqual(fresh_client.check_balance("alice")["value"], 1_000, places=5)

    def test_gui_discounts_history_and_key_import_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "store.db"
            exports = {}
            orders = [
                (2, 2, 1, 13_500),
                (2, 2, 2, 10_000),
                (1, 2.5, 3, 51_125),
                (3, 3.25, 0, 39_000),
            ]
            service = StoreService(database, TenSEALAdapter())
            with run_http(api_handler(service)) as api:
                with run_http(gui_handler(StoreClient(api, root / "keys"))) as gui:
                    self.assertIn(b"Toko IF4020", request(gui + "/"))
                    self.assertEqual(json.loads(request(gui + "/catalog"))["products"]["1"]["price"], 25_000)
                    for profile in ("balanced", "compact"):
                        def action(path, **fields):
                            return json.loads(request(gui + path, {"user_id": profile, **fields}))

                        self.assertAlmostEqual(action("/activate", profile=profile)["value"], 0, places=5)
                        self.assertAlmostEqual(action("/topup", amount=100_000.25)["value"], 100_000.25, places=5)
                        expected_balance = 100_000.25
                        for product_id, quantity, discount_id, expected_total in orders:
                            result = action("/transact", product_id=product_id, quantity=quantity, discount_id=discount_id)
                            expected_balance -= expected_total
                            self.assertAlmostEqual(result["total"]["value"], expected_total, delta=1)
                            self.assertAlmostEqual(result["balance"]["value"], expected_balance, delta=2)
                            self.assertTrue(result["total"]["preview"].endswith("…"))
                        self.assertLess(action("/balance")["value"], 0)
                        exports[profile] = request(gui + "/export-keys", {"user_id": profile})
                        bundle = KeyBundle.load(exports[profile])
                        persisted = json.loads(service.store.account(profile)["artifacts"])
                        self.assertNotIn("secret_context", persisted)
                        self.assertNotEqual(persisted["context"], bundle.secret_context)

            reopened = StoreService(database, TenSEALAdapter())
            with run_http(api_handler(reopened)) as api:
                with run_http(gui_handler(StoreClient(api, root / "imported"))) as gui:
                    for profile in exports:
                        fields = {"user_id": profile}
                        request(gui + "/import-keys", {**fields, "keys": exports[profile].decode()})
                        balance = json.loads(request(gui + "/balance", fields))
                        self.assertAlmostEqual(balance["value"], -13_624.75, delta=2)
                        history = json.loads(request(gui + "/history", fields))["transactions"]
                        self.assertEqual(len(history), 5)
                        self.assertEqual(history[0]["kind"], "topup")
                        for entry, (product_id, quantity, discount_id, total) in zip(history[1:], orders):
                            self.assertEqual((entry["product_id"], entry["discount_id"]), (product_id, discount_id))
                            self.assertAlmostEqual(entry["quantity"], quantity, places=5)
                            self.assertAlmostEqual(entry["total"]["value"], total, delta=1)
                            self.assertTrue(entry["metadata_preview"].endswith("…"))

    def test_invalid_transaction_metadata_leaves_balance_and_history_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            adapter = TenSEALAdapter()
            service = StoreService(root / "store.db", adapter)
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                client.activate("alice", "balanced")
                bundle = KeyBundle.load(client.export_keys("alice"))
                quantity = adapter.serialize(adapter.encrypt(2, bundle.artifacts.context))
                original_balance = service.check_balance("alice")
                with self.assertRaises(HTTPError) as error:
                    request(api + "/transact", {
                        "user_id": "alice",
                        "product_id": 1,
                        "discount_id": 3,
                        "quantity_ciphertext": quantity,
                        "metadata_ciphertext": quantity,
                    })
                with error.exception as response:
                    self.assertEqual(response.code, 400)
                self.assertEqual(service.check_balance("alice"), original_balance)
                self.assertEqual(service.get_transactions("alice"), [])
