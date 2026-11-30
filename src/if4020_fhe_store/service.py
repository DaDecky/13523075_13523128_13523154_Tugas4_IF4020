from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .fhe import CKKSAdapter, FHEError, PublicArtifacts
from .storage import Store


class StoreService:
    def __init__(self, database: str | Path = "store.sqlite3", adapter: CKKSAdapter | None = None) -> None:
        self.fhe = adapter or CKKSAdapter()
        self.store = Store(database)

    def activate(self, user_id: str, artifacts: PublicArtifacts) -> dict[str, str]:
        self.fhe.validate_artifacts(artifacts)
        if self.store.account(user_id) is not None:
            raise ValueError("account already exists")
        balance = self.fhe.encrypt(0, artifacts.public_key)
        self.store.create_account(user_id, asdict(artifacts), self.fhe.serialize(balance))
        return {"user_id": user_id, "balance": self.fhe.serialize(balance)}

    def _account(self, user_id: str) -> tuple[Any, PublicArtifacts]:
        row = self.store.account(user_id)
        if row is None:
            raise KeyError("account not found")
        artifacts = PublicArtifacts(**json.loads(row["artifacts"]))
        self.fhe.validate_artifacts(artifacts)
        return row, artifacts

    def check_balance(self, user_id: str) -> str:
        row, _ = self._account(user_id)
        return row["balance"]

    def topup(self, user_id: str, amount_ciphertext: str) -> str:
        row, artifacts = self._account(user_id)
        amount = self.fhe.deserialize(amount_ciphertext)
        current = self.fhe.deserialize(row["balance"])
        updated = self.fhe.add(current, amount)
        self.store.update_transaction(user_id, self.fhe.serialize(updated), {"kind": "topup", "amount": amount_ciphertext})
        return self.fhe.serialize(updated)

    def transact(self, user_id: str, price_ciphertext: str, quantity_ciphertext: str, metadata_ciphertext: str = "") -> dict[str, Any]:
        row, _ = self._account(user_id)
        price = self.fhe.deserialize(price_ciphertext)
        quantity = self.fhe.deserialize(quantity_ciphertext)
        total = self.fhe.multiply(self.fhe.multiply(price, quantity), self.fhe.encrypt(1, self._account(user_id)[1].public_key))
        balance = self.fhe.subtract(self.fhe.deserialize(row["balance"]), total)
        transaction_id = self.store.update_transaction(user_id, self.fhe.serialize(balance), {"kind": "transaction", "price": price_ciphertext, "quantity": quantity_ciphertext, "metadata": metadata_ciphertext, "total": self.fhe.serialize(total)})
        return {"transaction_id": transaction_id, "balance": self.fhe.serialize(balance), "total": self.fhe.serialize(total)}

    def get_transactions(self, user_id: str) -> list[dict]:
        self._account(user_id)
        return self.store.history(user_id)

