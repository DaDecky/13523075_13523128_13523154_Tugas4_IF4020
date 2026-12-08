from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import tenseal as ts

from .config import PROFILES
from .fhe import PublicArtifacts, ciphertext_fingerprint
from .tenseal_backend import TenSEALAdapter


ID_TOLERANCE = 0.01


@dataclass(frozen=True)
class KeyBundle:
    user_id: str
    artifacts: PublicArtifacts
    secret_context: str

    def export(self) -> bytes:
        return json.dumps({"version": 1, **asdict(self)}, separators=(",", ":")).encode()

    @classmethod
    def load(cls, data: bytes) -> KeyBundle:
        try:
            values = json.loads(data)
            if values["version"] != 1 or not isinstance(values["secret_context"], str):
                raise ValueError("unsupported key format")
            return cls(values["user_id"], PublicArtifacts(**values["artifacts"]), values["secret_context"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Berkas kunci lokal tidak valid.") from exc


class StoreClient:
    def __init__(self, server_url: str, key_dir: Path) -> None:
        self.server_url = server_url.rstrip("/")
        self.key_dir = key_dir
        self.fhe = TenSEALAdapter()

    def _request(self, path: str, payload: dict | None = None) -> dict:
        data = None if payload is None else json.dumps(payload).encode()
        request = Request(self.server_url + path, data, {"Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=10) as response:
                return json.load(response)
        except HTTPError as exc:
            with exc:
                try:
                    error = json.load(exc).get("error")
                except ValueError:
                    error = None
            raise ValueError(error or f"Server toko mengembalikan HTTP {exc.code}.") from exc
        except (URLError, TimeoutError) as exc:
            raise ValueError("Server toko tidak dapat dihubungi.") from exc

    def _key_file(self, user_id: str) -> Path:
        if not isinstance(user_id, str) or not user_id.strip() or len(user_id) > 64:
            raise ValueError("Isi ID akun dengan 1 sampai 64 karakter.")
        return self.key_dir / (hashlib.sha256(user_id.encode()).hexdigest() + ".json")

    def _load_account(self, user_id: str) -> tuple[KeyBundle, ts.Context]:
        try:
            bundle = KeyBundle.load(self._key_file(user_id).read_bytes())
        except FileNotFoundError as exc:
            raise ValueError("Kunci akun belum ada di perangkat ini. Aktifkan akun baru atau impor kunci.") from exc
        if bundle.user_id != user_id:
            raise ValueError("ID akun pada berkas kunci tidak cocok.")
        return bundle, self.fhe.load_local_context(bundle.artifacts, bundle.secret_context)

    def _save_keys(self, bundle: KeyBundle, *, replace: bool = False) -> None:
        path = self._key_file(bundle.user_id)
        self.key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.key_dir, delete=False) as temp:
            temp_path = Path(temp.name)
            temp.write(bundle.export())
            temp.flush()
            os.fsync(temp.fileno())
        try:
            if replace:
                temp_path.replace(path)
            else:
                os.link(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)

    def import_keys(self, user_id: str, data: bytes) -> None:
        bundle = KeyBundle.load(data)
        if bundle.user_id != user_id:
            raise ValueError("ID akun pada berkas kunci tidak cocok.")
        local = self.fhe.load_local_context(bundle.artifacts, bundle.secret_context)
        try:
            self._save_keys(bundle)
        except FileExistsError:
            if self._key_file(user_id).read_bytes() == bundle.export():
                return
            # Replace a conflicting local file only when the import opens the account on the store.
            try:
                self._value(self._balance_ciphertext(user_id), bundle, local)
            except ValueError as exc:
                raise ValueError("Kunci tetap tersimpan. Kunci impor harus cocok dengan akun di server.") from exc
            self._save_keys(bundle, replace=True)

    def export_keys(self, user_id: str) -> bytes:
        bundle, _ = self._load_account(user_id)
        return bundle.export()

    def catalog(self) -> dict:
        return self._request("/catalog")

    def activate(self, user_id: str, profile: str) -> dict:
        path = self._key_file(user_id)
        if not path.exists():
            if profile not in PROFILES:
                raise ValueError("Profil CKKS tidak dikenal.")
            artifacts, secret = self.fhe.generate_public_artifacts(PROFILES[profile])
            try:
                self._save_keys(KeyBundle(user_id, artifacts, secret))
            except FileExistsError:
                pass
        bundle, local = self._load_account(user_id)
        result = self._request("/activate", {
            "user_id": user_id,
            "artifacts": asdict(bundle.artifacts),
            "initial_balance": self._encrypt([0], bundle),
        })
        return self._value(result["balance"], bundle, local)

    def check_balance(self, user_id: str) -> dict:
        bundle, local = self._load_account(user_id)
        return self._value(self._balance_ciphertext(user_id), bundle, local)

    def _balance_ciphertext(self, user_id: str) -> str:
        return self._request("/balance?" + urlencode({"user_id": user_id}))["balance"]

    def topup(self, user_id: str, amount: float) -> dict:
        amount = self._positive(amount, "Nominal topup")
        bundle, local = self._load_account(user_id)
        balance = self._balance_ciphertext(user_id)
        current, = self._decrypt(balance, bundle, local)
        self._check_money_range(local, amount, current + amount)
        result = self._request("/topup", {
            "user_id": user_id,
            "amount_ciphertext": self._encrypt([amount], bundle),
            "balance_fingerprint": ciphertext_fingerprint(balance),
        })
        return self._value(result["balance"], bundle, local)

    def batch_transact(self, user_id: str, orders: list[dict[str, int]], quantities: list[float]) -> dict:
        if not 1 <= len(orders) <= 4096 or len(orders) != len(quantities):
            raise ValueError("Jumlah pesanan dan kuantitas harus sama, antara 1 dan 4096.")
        if any(not isinstance(order, dict) for order in orders):
            raise ValueError("Pesanan batch harus berupa objek.")
        normalized = []
        for order, quantity in zip(orders, quantities):
            if type(order.get("product_id")) is not int or type(order.get("discount_id")) is not int:
                raise ValueError("ID produk dan diskon harus berupa integer.")
            normalized.append({"product_id": order["product_id"], "discount_id": order["discount_id"]})
            self._positive(quantity, "Kuantitas")
        bundle, local = self._load_account(user_id)
        catalog = self.catalog()
        values_to_check: list[float] = []
        for order, quantity in zip(normalized, quantities):
            product_key = str(order["product_id"])
            discount_key = str(order["discount_id"])
            if product_key not in catalog["products"] or discount_key not in catalog["discounts"]:
                raise ValueError("Pilih produk dan kode diskon yang tersedia.")
            price = catalog["products"][product_key]["price"]
            discount = catalog["discounts"][discount_key]
            subtotal = price * float(quantity)
            total = subtotal * (1 - discount["rate"]) - discount["fixed"]
            values_to_check.extend((subtotal, total))
        self._check_money_range(local, *values_to_check)
        encoded = self._encrypt([float(quantity) for quantity in quantities], bundle)
        result = self._request("/batch-transact", {
            "user_id": user_id,
            "orders": normalized,
            "quantity_ciphertext": encoded,
        })
        values = self._decrypt(result["total_ciphertext"], bundle, local, size=len(normalized))
        preview = self._preview(result["total_ciphertext"])
        return {"count": result["count"], "totals": [{"value": value, "preview": preview} for value in values]}

    def transact(self, user_id: str, product_id: int, quantity: float, discount_id: int) -> dict:
        if type(product_id) is not int or type(discount_id) is not int:
            raise ValueError("Pilih produk dan kode diskon yang tersedia.")
        quantity = self._positive(quantity, "Kuantitas")
        bundle, local = self._load_account(user_id)
        catalog = self.catalog()
        try:
            price = catalog["products"][str(product_id)]["price"]
            discount = catalog["discounts"][str(discount_id)]
        except KeyError as exc:
            raise ValueError("Pilih produk dan kode diskon yang tersedia.") from exc
        balance = self._balance_ciphertext(user_id)
        current, = self._decrypt(balance, bundle, local)
        subtotal = price * quantity
        total = subtotal * (1 - discount["rate"]) - discount["fixed"]
        if total <= 0:
            raise ValueError("Tagihan harus lebih besar dari nol.")
        self._check_money_range(local, subtotal, total, current - total)
        result = self._request("/transact", {
            "user_id": user_id,
            "product_id": product_id,
            "discount_id": discount_id,
            "quantity_ciphertext": self._encrypt([quantity], bundle),
            "metadata_ciphertext": self._encrypt([product_id, quantity, discount_id], bundle),
            "balance_fingerprint": ciphertext_fingerprint(balance),
        })
        return {
            "id": result["transaction_id"],
            "balance": self._value(result["balance"], bundle, local),
            "total": self._value(result["total"], bundle, local),
        }

    def history(self, user_id: str) -> list[dict]:
        bundle, local = self._load_account(user_id)
        result = self._request("/transactions?" + urlencode({"user_id": user_id}))
        history = []
        for record in result["transactions"]:
            metadata = json.loads(record["metadata"])
            row = {
                "id": record["id"],
                "kind": metadata["kind"],
                "balance": self._value(record["balance"], bundle, local),
            }
            if metadata["kind"] == "topup":
                row["amount"] = self._value(metadata["amount"], bundle, local)
            else:
                row["total"] = self._value(metadata["total"], bundle, local)
                if metadata["metadata"]:
                    product_id, quantity, discount_id = self._decrypt(metadata["metadata"], bundle, local, size=3)
                    row.update({
                        "product_id": self._numeric_id(product_id),
                        "quantity": quantity,
                        "discount_id": self._numeric_id(discount_id),
                        "metadata_preview": self._preview(metadata["metadata"]),
                    })
            history.append(row)
        return history

    def _encrypt(self, values: list[float], bundle: KeyBundle) -> str:
        return self.fhe.serialize(self.fhe.encrypt_vector(values, bundle.artifacts.key_reference))

    def _decrypt(self, encoded: str, bundle: KeyBundle, local: ts.Context, *, size: int = 1) -> list[float]:
        ciphertext = self.fhe.deserialize(encoded, bundle.artifacts.key_reference, size=size)
        values = self.fhe.decrypt(ciphertext, local)
        if not all(math.isfinite(value) for value in values):
            raise ValueError("Hasil dekripsi tidak dapat ditampilkan.")
        return values

    def _value(self, encoded: str, bundle: KeyBundle, local: ts.Context) -> dict:
        value, = self._decrypt(encoded, bundle, local)
        return {"value": value, "preview": self._preview(encoded)}

    def _check_money_range(self, context: ts.Context, *values: float) -> None:
        limit = self.fhe.money_limit(context)
        if not all(abs(value) <= limit for value in values):
            rupiah_limit = f"{limit:,}".replace(",", ".")
            raise ValueError(f"Nominal atau saldo akhir melebihi batas CKKS akun (±Rp{rupiah_limit}).")

    @staticmethod
    def _preview(encoded: str) -> str:
        # Sample the middle of the payload, clear of the fingerprint and serialization headers.
        start = len(encoded) // 8 * 4
        return encoded[start:start + 48] + "…"

    @staticmethod
    def _positive(value: float, label: str) -> float:
        if type(value) not in (int, float) or value <= 0 or not math.isfinite(value):
            raise ValueError(f"{label} harus berupa angka positif.")
        return float(value)

    @staticmethod
    def _numeric_id(value: float) -> int:
        rounded = round(value)
        if abs(value - rounded) > ID_TOLERANCE:
            raise ValueError("ID pada metadata berada di luar toleransi CKKS.")
        return rounded
