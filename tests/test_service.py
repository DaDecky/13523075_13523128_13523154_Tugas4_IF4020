import tempfile
import unittest
from pathlib import Path

from if4020_fhe_store import CKKSAdapter
from if4020_fhe_store.service import StoreService

class StoreServiceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.database = Path(self.directory.name) / "store.sqlite3"
        self.adapter = CKKSAdapter()
        self.artifacts, self.secret = self.adapter.generate_public_artifacts()
        self.service = StoreService(self.database, self.adapter)
        self.service.activate("alice", self.artifacts)
    def tearDown(self): self.directory.cleanup()
    def enc(self, value): return self.adapter.serialize(self.adapter.encrypt(value, self.artifacts.public_key))
    def dec(self, value): return self.adapter.decrypt(self.adapter.deserialize(value), self.secret, self.artifacts.public_key)
    def test_activation_and_topup_keep_secret_local(self):
        self.service.topup("alice", self.enc(25))
        self.assertEqual(self.dec(self.service.check_balance("alice")), 25)
        self.assertNotIn(self.secret, str(self.service.store.account("alice")))
    def test_transaction_uses_two_ciphertext_multiplications(self):
        self.service.topup("alice", self.enc(100))
        result = self.service.transact("alice", self.enc(10), self.enc(3))
        total = self.adapter.deserialize(result["total"])
        self.assertEqual(self.dec(result["balance"]), 70)
        self.assertEqual(self.dec(result["total"]), 30)
        self.assertEqual(total.operations.count("multiply"), 2)
        self.assertIn("relinearize", total.operations)
        self.assertIn("rescale", total.operations)
    def test_persistence_and_key_mismatch(self):
        self.service.topup("alice", self.enc(11))
        reopened = StoreService(self.database, self.adapter)
        self.assertEqual(self.dec(reopened.check_balance("alice")), 11)
        other, other_secret = self.adapter.generate_public_artifacts()
        with self.assertRaises(ValueError): self.adapter.decrypt(self.adapter.deserialize(reopened.check_balance("alice")), other_secret, other.public_key)

if __name__ == "__main__": unittest.main()

