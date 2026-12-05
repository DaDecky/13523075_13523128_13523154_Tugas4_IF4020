from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .catalog import DISCOUNTS, PRODUCTS, Discount
from .fhe import CKKSAdapter, PublicArtifacts, ciphertext_fingerprint
from .storage import Store
from .tenseal_backend import TenSEALAdapter


class BalanceChangedError(ValueError):
    pass


class StoreService:
    def __init__(
        self,
        database: str | Path = "store.sqlite3",
        adapter: CKKSAdapter | TenSEALAdapter | None = None,
    ) -> None:
        self.fhe = adapter or TenSEALAdapter()
        self.store = Store(database)

    def activate(
        self, user_id: str, artifacts: PublicArtifacts, initial_balance: str | None = None
    ) -> dict[str, str]:
        self.fhe.validate_artifacts(artifacts)
        key = artifacts.key_reference
        if initial_balance is None:
            initial_balance = self.fhe.serialize(self.fhe.encrypt(0, key))
        else:
            self.fhe.deserialize(initial_balance, key)
        try:
            self.store.create_account(user_id, asdict(artifacts), initial_balance)
        except sqlite3.IntegrityError as exc:
            raise ValueError("account already exists") from exc
        return {"user_id": user_id, "balance": initial_balance}

    def _account(
        self, user_id: str, connection: sqlite3.Connection | None = None
    ) -> tuple[sqlite3.Row, PublicArtifacts]:
        row = self.store.account(user_id, connection)
        if row is None:
            raise KeyError("account not found")
        artifacts = PublicArtifacts(**json.loads(row["artifacts"]))
        self.fhe.validate_artifacts(artifacts)
        return row, artifacts

    def check_balance(self, user_id: str) -> str:
        row, _ = self._account(user_id)
        return row["balance"]

    @staticmethod
    def _check_balance_fingerprint(balance: str, expected: str | None) -> None:
        if expected is not None and ciphertext_fingerprint(balance) != expected:
            raise BalanceChangedError("Saldo sudah berubah. Silakan ulangi permintaan.")

    def topup(
        self, user_id: str, amount_ciphertext: str, *, balance_fingerprint: str | None = None
    ) -> str:
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row, artifacts = self._account(user_id, db)
            self._check_balance_fingerprint(row["balance"], balance_fingerprint)
            key = artifacts.key_reference
            amount = self.fhe.deserialize(amount_ciphertext, key)
            current = self.fhe.deserialize(row["balance"], key)
            balance = self.fhe.serialize(self.fhe.add(current, amount))
            self.store.update_transaction(db, user_id, balance, {"kind": "topup", "amount": amount_ciphertext})
        return balance

    def transact(
        self, user_id: str, price_ciphertext: str, quantity_ciphertext: str, metadata_ciphertext: str = ""
    ) -> dict:
        return self._transact(user_id, price_ciphertext, quantity_ciphertext, metadata_ciphertext, DISCOUNTS[0])

    def batch_transact(self, user_id: str, orders: list[dict], quantity_ciphertext: str) -> dict:
        if not 1 <= len(orders) <= 4096:
            raise ValueError("batch harus berisi 1 sampai 4096 pesanan")
        normalized: list[tuple[int, int]] = []
        for order in orders:
            if not isinstance(order, dict) or type(order.get("product_id")) is not int:
                raise ValueError("product_id harus berupa integer")
            if type(order.get("discount_id")) is not int:
                raise ValueError("discount_id harus berupa integer")
            product_id, discount_id = order["product_id"], order["discount_id"]
            if product_id not in PRODUCTS:
                raise ValueError("unknown product ID")
            if discount_id not in DISCOUNTS:
                raise ValueError("unknown discount ID")
            normalized.append((product_id, discount_id))
        with self.store.connect() as db:
            _, artifacts = self._account(user_id, db)
        key = artifacts.key_reference
        quantity = self.fhe.deserialize(quantity_ciphertext, key, size=len(normalized))
        prices = self.fhe.encrypt_vector([PRODUCTS[p].price for p, _ in normalized], key)
        factors = self.fhe.encrypt_vector([1 - DISCOUNTS[d].rate for _, d in normalized], key)
        fixed = self.fhe.encrypt_vector([DISCOUNTS[d].fixed for _, d in normalized], key)
        subtotal = self.fhe.multiply(prices, quantity)
        discounted = self.fhe.multiply(subtotal, factors)
        total = self.fhe.subtract(discounted, fixed)
        return {"count": len(normalized), "total_ciphertext": self.fhe.serialize(total)}

    def purchase(
        self, user_id: str, product_id: int, discount_id: int, quantity_ciphertext: str, metadata_ciphertext: str,
        *, balance_fingerprint: str | None = None,
    ) -> dict:
        if type(product_id) is not int or product_id not in PRODUCTS:
            raise ValueError("unknown product ID")
        if type(discount_id) is not int or discount_id not in DISCOUNTS:
            raise ValueError("unknown discount ID")
        return self._transact(
            user_id, PRODUCTS[product_id].price, quantity_ciphertext, metadata_ciphertext, DISCOUNTS[discount_id],
            balance_fingerprint=balance_fingerprint,
        )

    def _transact(
        self, user_id: str, price: int | str, quantity_ciphertext: str, metadata_ciphertext: str, discount: Discount,
        *, balance_fingerprint: str | None = None,
    ) -> dict:
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row, artifacts = self._account(user_id, db)
            self._check_balance_fingerprint(row["balance"], balance_fingerprint)
            key = artifacts.key_reference
            if isinstance(price, int):
                self.fhe.deserialize(metadata_ciphertext, key, size=3)
                encrypted_price = self.fhe.encrypt(price, key)
            else:
                encrypted_price = self.fhe.deserialize(price, key)
            quantity = self.fhe.deserialize(quantity_ciphertext, key)
            factor = self.fhe.encrypt(1 - discount.rate, key)
            fixed = self.fhe.encrypt(discount.fixed, key)
            subtotal = self.fhe.multiply(encrypted_price, quantity)
            discounted = self.fhe.multiply(subtotal, factor)
            total = self.fhe.subtract(discounted, fixed)
            balance = self.fhe.subtract(self.fhe.deserialize(row["balance"], key), total)
            encoded_total = self.fhe.serialize(total)
            encoded_balance = self.fhe.serialize(balance)
            metadata = {
                "kind": "transaction",
                "quantity": quantity_ciphertext,
                "metadata": metadata_ciphertext,
                "total": encoded_total,
            }
            if isinstance(price, str):
                metadata["price"] = price
            transaction_id = self.store.update_transaction(db, user_id, encoded_balance, metadata)
        return {"transaction_id": transaction_id, "balance": encoded_balance, "total": encoded_total}

    def get_transactions(self, user_id: str) -> list[dict]:
        self._account(user_id)
        return self.store.history(user_id)
