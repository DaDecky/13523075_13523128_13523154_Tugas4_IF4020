import base64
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
from if4020_fhe_store.config import CKKSParameters
from if4020_fhe_store.fhe import ciphertext_fingerprint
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
    def test_previews_differ_when_serialization_headers_match(self):
        header = bytes(160)
        first = base64.b64encode(header + bytes([1]) * 320).decode("ascii")
        second = base64.b64encode(header + bytes([2]) * 320).decode("ascii")
        first_preview = StoreClient._preview(first)
        self.assertRegex(first_preview, r"[A-Za-z0-9+/]{48}…$")
        self.assertNotEqual(first_preview, StoreClient._preview(second))

    def test_large_purchases_and_later_topups_keep_their_sign(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = StoreService(root / "store.db", TenSEALAdapter())
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                for profile, amount in (("balanced", 1_000_000), ("compact", 3_000_000)):
                    with self.subTest(profile=profile):
                        client.activate(profile, profile)
                        client.topup(profile, amount)
                        first_order = client.transact(profile, 1, 1, 0)
                        self.assertAlmostEqual(first_order["balance"]["value"], amount - 25_000, delta=0.2)

                        # The account balance remains at the post-checkout level when topped up again.
                        topup = client.topup(profile, amount)
                        self.assertAlmostEqual(topup["value"], 2 * amount - 25_000, delta=0.2)

                        second_order = client.transact(profile, 1, 120, 3)
                        self.assertAlmostEqual(second_order["total"]["value"], 2_548_000, delta=15)
                        expected_balance = 2 * amount - 25_000 - 2_548_000
                        self.assertAlmostEqual(second_order["balance"]["value"], expected_balance, delta=15)
                        self.assertAlmostEqual(client.check_balance(profile)["value"], expected_balance, delta=15)
                        self.assertEqual(len(client.history(profile)), 4)

    def test_legacy_key_import_preserves_balance_and_rejects_out_of_range_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "store.db"
            adapter = TenSEALAdapter()
            service = StoreService(database, adapter)
            profiles = (
                CKKSParameters("balanced", 8192, (60, 40, 40, 60), 2**40),
                CKKSParameters("compact", 8192, (60, 38, 38, 60), 2**38),
            )
            backups = {}
            for profile in profiles:
                artifacts, secret = adapter.generate_public_artifacts(profile)
                service.activate(profile.name, artifacts)
                service.topup(profile.name, adapter.serialize(adapter.encrypt(100_000, artifacts.context)))
                backups[profile.name] = KeyBundle(profile.name, artifacts, secret).export()

            reopened = StoreService(database, TenSEALAdapter())
            with run_http(api_handler(reopened)) as api:
                client = StoreClient(api, root / "recovered")
                for name, backup in backups.items():
                    with self.subTest(profile=name):
                        client.import_keys(name, backup)
                        self.assertAlmostEqual(client.check_balance(name)["value"], 100_000, delta=0.01)
                        posted = client.transact(name, 1, 1, 0)
                        self.assertAlmostEqual(posted["balance"]["value"], 75_000, delta=0.2)
                        balance = reopened.check_balance(name)
                        with self.assertRaisesRegex(ValueError, "melebihi batas CKKS"):
                            client.topup(name, 3_000_000)
                        with self.assertRaisesRegex(ValueError, "melebihi batas CKKS"):
                            client.transact(name, 1, 120, 3)
                        self.assertEqual(reopened.check_balance(name), balance)
                        self.assertEqual(len(client.history(name)), 2)

    def test_stale_balance_fingerprint_rejects_topup_and_purchase_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            adapter = TenSEALAdapter()
            service = StoreService(root / "store.db", adapter)
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                client.activate("alice", "balanced")
                token = ciphertext_fingerprint(service.check_balance("alice"))
                client.topup("alice", 10_000)
                current_balance = service.check_balance("alice")
                key = KeyBundle.load(client.export_keys("alice")).artifacts.context
                topup = {"amount_ciphertext": adapter.serialize(adapter.encrypt(5_000, key))}
                purchase = {
                    "product_id": 1,
                    "discount_id": 0,
                    "quantity_ciphertext": adapter.serialize(adapter.encrypt(2, key)),
                    "metadata_ciphertext": adapter.serialize(adapter.encrypt_vector([1, 2, 0], key)),
                }
                for path, fields in (("/topup", topup), ("/transact", purchase)):
                    with self.subTest(path=path):
                        with self.assertRaises(HTTPError) as error:
                            request(api + path, {"user_id": "alice", "balance_fingerprint": token, **fields})
                        with error.exception as response:
                            self.assertEqual(response.code, 409)
                        self.assertEqual(service.check_balance("alice"), current_balance)
                        self.assertEqual(len(service.get_transactions("alice")), 1)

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

    def test_batch_transact_evaluates_two_and_eight_slots_in_one_ciphertext(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            adapter = TenSEALAdapter()
            service = StoreService(root / "store.db", adapter)
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                client.activate("batch", "balanced")
                orders = [
                    {"product_id": 1, "discount_id": 0},
                    {"product_id": 2, "discount_id": 1},
                    {"product_id": 3, "discount_id": 2},
                    {"product_id": 1, "discount_id": 3},
                    {"product_id": 2, "discount_id": 3},
                    {"product_id": 3, "discount_id": 0},
                    {"product_id": 1, "discount_id": 1},
                    {"product_id": 2, "discount_id": 2},
                ]
                quantities = [2, 4, 3, 2.5, 10, 3, 1, 4]
                expected = [50_000, 27_000, 31_000, 51_125, 61_750, 36_000, 22_500, 25_000]
                for count in (2, 8):
                    result = client.batch_transact("batch", orders[:count], quantities[:count])
                    self.assertEqual(result["count"], count)
                    self.assertEqual(len(result["totals"]), count)
                    self.assertAlmostEqual(client.check_balance("batch")["value"], 0, delta=0.01)
                    self.assertEqual(client.history("batch"), [])
                    for actual, reference in zip(result["totals"], expected[:count]):
                        self.assertAlmostEqual(actual["value"], reference, delta=0.2)
                        self.assertTrue(actual["preview"].endswith("…"))

                client.activate("scalar", "balanced")
                for order, quantity, reference in zip(orders[:8], quantities[:8], expected[:8]):
                    result = client.transact("scalar", order["product_id"], quantity, order["discount_id"])
                    self.assertAlmostEqual(result["total"]["value"], reference, delta=0.2)

    def test_batch_transact_rejects_empty_oversized_and_mismatched_slot_batches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            adapter = TenSEALAdapter()
            service = StoreService(root / "store.db", adapter)
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                client.activate("batch-limit", "balanced")
                bundle = KeyBundle.load(client.export_keys("batch-limit"))
                original_balance = service.check_balance("batch-limit")
                sample_ct = adapter.serialize(adapter.encrypt_vector([1.0, 2.0, 3.0], bundle.artifacts.context))

                with self.assertRaisesRegex(ValueError, "1 dan 4096"):
                    client.batch_transact("batch-limit", [], [])
                oversized_orders = [{"product_id": 1, "discount_id": 0}] * 4097
                with self.assertRaisesRegex(ValueError, "1 dan 4096"):
                    client.batch_transact("batch-limit", oversized_orders, [1.0] * 4097)

                invalid_payloads = [
                    {"user_id": "batch-limit", "orders": [], "quantity_ciphertext": sample_ct},
                    {"user_id": "batch-limit", "orders": oversized_orders, "quantity_ciphertext": sample_ct},
                    {
                        "user_id": "batch-limit",
                        "orders": [{"product_id": 1, "discount_id": 0}, {"product_id": 2, "discount_id": 1}],
                        "quantity_ciphertext": sample_ct,  # 3 slots for 2 orders
                    },
                ]
                for payload in invalid_payloads:
                    with self.assertRaises(HTTPError) as error:
                        request(api + "/batch-transact", payload)
                    with error.exception as response:
                        self.assertEqual(response.code, 400)

                self.assertEqual(service.check_balance("batch-limit"), original_balance)
                self.assertEqual(service.get_transactions("batch-limit"), [])

                with self.assertRaisesRegex(ValueError, "melebihi batas CKKS"):
                    client.batch_transact("batch-limit", [{"product_id": 1, "discount_id": 0}], [10_000_000])

    def test_small_negative_balance_stays_negative_before_display_rounding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = StoreService(root / "store.db", TenSEALAdapter())
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                for profile in ("balanced", "compact"):
                    with self.subTest(profile=profile):
                        user = f"tiny-neg-{profile}"
                        client.activate(user, profile)
                        client.topup(user, 100)
                        result = client.transact(user, 1, 0.00400008, 0)
                        self.assertLess(result["balance"]["value"], 0)
                        self.assertAlmostEqual(result["balance"]["value"], -0.002, delta=0.001)
                        self.assertLess(client.check_balance(user)["value"], 0)

    def test_client_rejects_nonpositive_catalog_total(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = StoreService(root / "store.db", TenSEALAdapter())
            with run_http(api_handler(service)) as api:
                client = StoreClient(api, root / "keys")
                client.activate("alice", "balanced")
                client.topup("alice", 10_000)
                with self.assertRaisesRegex(ValueError, "Tagihan harus lebih besar dari nol"):
                    client.transact("alice", 2, 0.1, 2)
                self.assertAlmostEqual(client.check_balance("alice")["value"], 10_000, delta=0.01)
                history = client.history("alice")
                self.assertEqual(len(history), 1)
                self.assertEqual(history[0]["kind"], "topup")
                self.assertAlmostEqual(history[0]["amount"]["value"], 10_000, delta=0.01)
                self.assertAlmostEqual(history[0]["balance"]["value"], 10_000, delta=0.01)

    def test_gui_rejects_nonlocal_get_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = StoreService(root / "store.db", TenSEALAdapter())
            with run_http(gui_handler(StoreClient("http://127.0.0.1:1", root / "keys"))) as gui:
                request = Request(gui + "/", headers={"Host": "evil.test", "Origin": "http://evil.test"})
                with self.assertRaises(HTTPError) as error:
                    urlopen(request, timeout=10)
                self.assertEqual(error.exception.code, 403)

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
