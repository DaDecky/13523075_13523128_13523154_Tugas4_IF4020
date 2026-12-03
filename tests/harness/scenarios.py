"""Run test scenarios U01-U10 against a real store server process.

Usage (from the repository root):
    uv run --locked python tests/harness/scenarios.py            # all scenarios
    uv run --locked python tests/harness/scenarios.py U03 U08    # a subset

Results go to tests/results/scenarios/: one JSON file per scenario,
summary.json, summary.md, and json_examples.json (ciphertext payload samples).
Decrypted values and references stay in these local files and are never sent
to the server.
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
import tempfile
import time
import traceback
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tenseal as ts  # noqa: E402
import tenseal.sealapi as sealapi  # noqa: E402

from common import (  # noqa: E402
    ID_TOLERANCE, QUANTITY_TOLERANCE, RELATIVE_TOLERANCE, RESULTS, ZERO_TOLERANCE,
    RecordingClient, bill_bound, environment, errors, http, server_process, sha256, short,
    strip_fingerprint, write_json,
)
from if4020_fhe_store.catalog import Discount  # noqa: E402
from if4020_fhe_store.client import StoreClient  # noqa: E402
from if4020_fhe_store.config import PROFILES  # noqa: E402
from if4020_fhe_store.fhe import FHEError  # noqa: E402
from if4020_fhe_store.service import StoreService  # noqa: E402
from if4020_fhe_store.tenseal_backend import TenSEALAdapter  # noqa: E402

OUT = RESULTS / "scenarios"
GUI_NEGATIVE_THRESHOLD = -0.005  # index.html marks balance.value <= -0.005 as negative

SCENARIOS: dict[str, dict[str, Any]] = {}


def scenario(sid: str, kategori: str, masukan: str, langkah: list[str], diharapkan: str):
    def register(fn: Callable[["Context"], tuple[str, bool, dict]]):
        SCENARIOS[sid] = {
            "id": sid, "kategori": kategori, "masukan": masukan,
            "langkah": langkah, "diharapkan": diharapkan, "fn": fn,
        }
        return fn
    return register


class Context:
    """Shared state: one server process, temporary key folders, recorded JSON."""

    def __init__(self, workdir: Path, api: str, database: Path) -> None:
        self.workdir = workdir
        self.api = api
        self.database = database
        self.recorders: list[RecordingClient] = []
        self.catalog = http(api + "/catalog")[1]

    def client(self, name: str, api: str | None = None) -> StoreClient:
        client = StoreClient(api or self.api, self.workdir / "keys" / name)
        self.recorders.append(RecordingClient(client))
        return client

    def bill(self, product_id: int, quantity: float, discount_id: int) -> Decimal:
        price = Decimal(str(self.catalog["products"][str(product_id)]["price"]))
        discount = self.catalog["discounts"][str(discount_id)]
        rate, fixed = Decimal(str(discount["rate"])), Decimal(str(discount["fixed"]))
        return price * Decimal(str(quantity)) * (1 - rate) - fixed

    def balance_ct(self, user_id: str, api: str | None = None) -> str:
        status, body = http(f"{api or self.api}/balance?user_id={user_id}")
        assert status == 200, body
        return body["balance"]

    def history_len(self, user_id: str) -> int:
        status, body = http(f"{self.api}/transactions?user_id={user_id}")
        return len(body["transactions"]) if status == 200 else -1


def within(value: float, reference: Decimal | float, bound: float) -> bool:
    return abs(Decimal(repr(value)) - Decimal(str(reference))) <= Decimal(str(bound))


def keys(client: StoreClient, user_id: str):
    return client._load_account(user_id)  # (KeyBundle, private TenSEAL context)


def full_context(params) -> ts.Context:
    """Secret + relinearization keys in one context, built like TenSEALAdapter does.

    The app keeps only the secret key locally and sends relinearization keys to the
    server; isolated experiments need both in one place.
    """
    context = ts.context(ts.SCHEME_TYPE.CKKS, params.poly_modulus_degree,
                         coeff_mod_bit_sizes=list(params.coeff_mod_bit_sizes), n_threads=1)
    context.global_scale = params.global_scale
    context.generate_relin_keys()
    return context


def level_info(vector: ts.CKKSVector, context: ts.Context) -> dict[str, Any]:
    cipher = vector.ciphertext()[0]
    data = context.seal_context().data.get_context_data(cipher.parms_id())
    return {
        "chain_index": data.chain_index(),
        "remaining_modulus_bits": [prime.bit_count() for prime in data.parms().coeff_modulus()],
        "log2_scale": round(__import__("math").log2(cipher.scale), 4),
    }


# ---------------------------------------------------------------------------
@scenario(
    "U01", "Aktivasi dan saldo awal",
    "Akun baru per profil (balanced, compact); saldo awal Enc(0) dari klien.",
    ["Klien membangkitkan kunci dan mengenkripsi 0.", "POST /activate dengan konteks publik dan Enc(0).",
     "GET /balance lalu dekripsi di klien.", "Periksa konteks tersimpan di server tidak memuat secret key."],
    f"Saldo hasil dekripsi |ŷ| ≤ {ZERO_TOLERANCE}; muatan aktivasi dan basis data tanpa secret key.",
)
def u01(ctx: Context):
    rows, ok = [], True
    for profile in PROFILES:
        user = f"u01-{profile}"
        client = ctx.client(user)
        client.activate(user, profile)
        value = client.check_balance(user)["value"]
        bundle, _ = keys(client, user)
        activate_payload = next(e["request"] for e in ctx.recorders[-1].log if e["path"] == "/activate")
        secret_in_payload = bundle.secret_context in json.dumps(activate_payload)
        with sqlite3.connect(ctx.database) as db:
            stored = json.loads(db.execute("SELECT artifacts FROM accounts WHERE user_id=?", (user,)).fetchone()[0])
        stored_ctx = ts.context_from(base64.b64decode(stored["context"]))
        passed = abs(value) <= ZERO_TOLERANCE and not secret_in_payload and not stored_ctx.has_secret_key()
        ok &= passed
        rows.append({
            "profile": profile, **errors(0, value), "tolerance": ZERO_TOLERANCE,
            "secret_key_in_activate_payload": secret_in_payload,
            "server_context_has_secret_key": stored_ctx.has_secret_key(),
            "server_context_has_public_key": stored_ctx.has_public_key(),
            "server_context_has_relin_keys": stored_ctx.has_relin_keys(),
            "pass": passed,
        })
    actual = "; ".join(f"{r['profile']}: ŷ={float(r['decrypted_raw']):.3e}" for r in rows)
    return actual + "; secret key tidak terkirim dan tidak tersimpan di server.", ok, {"rows": rows}


@scenario(
    "U02", "Persistensi kunci dan sesi",
    "Per profil: topup 100000, beli produk 2 x2 diskon 1; ekspor kunci ke berkas.",
    ["Jalankan server (proses A) dan klien; lakukan transaksi; ekspor berkas kunci.",
     "Hentikan server dan klien.", "Jalankan server baru (proses B) dengan basis data yang sama.",
     "(a) Klien baru dengan folder kunci kosong mengimpor berkas ekspor.",
     "(b) Klien baru memakai folder kunci lama tanpa impor.",
     "Dekripsi saldo dan riwayat; bandingkan dengan sebelum restart; lanjutkan satu topup."],
    "Saldo dan riwayat sama seperti sebelum restart; konteks publik di server dan berkas kunci tidak berubah.",
)
def u02(ctx: Context):
    database = ctx.workdir / "u02.sqlite3"
    rows, ok = [], True
    before: dict[str, dict[str, Any]] = {}
    with server_process(database) as api:
        for profile in PROFILES:
            user = f"u02-{profile}"
            client = ctx.client(user, api)
            client.activate(user, profile)
            client.topup(user, 100_000)
            client.transact(user, 2, 2, 1)
            export_path = ctx.workdir / f"{user}.if4020-keys.json"
            export_path.write_bytes(client.export_keys(user))
            key_file = client._key_file(user)
            with sqlite3.connect(database) as db:
                context = json.loads(db.execute("SELECT artifacts FROM accounts WHERE user_id=?", (user,)).fetchone()[0])["context"]
            before[profile] = {
                "balance": client.check_balance(user)["value"],
                "balance_ct_sha256": sha256(ctx.balance_ct(user, api)),
                "history": [(h["kind"], h.get("amount", h.get("total"))["value"]) for h in client.history(user)],
                "server_context_sha256": sha256(context),
                "key_file_sha256": sha256(key_file.read_bytes()),
                "key_file": key_file, "export": export_path,
            }
    expected = float(Decimal(100_000) - ctx.bill(2, 2, 1))
    with server_process(database) as api:  # new process, same database
        for profile, prev in before.items():
            user = f"u02-{profile}"
            with sqlite3.connect(database) as db:
                context = json.loads(db.execute("SELECT artifacts FROM accounts WHERE user_id=?", (user,)).fetchone()[0])["context"]
            for mode in ("import", "same_key_dir"):
                if mode == "import":
                    client = StoreClient(api, ctx.workdir / "keys" / f"{user}-fresh")
                    client.import_keys(user, prev["export"].read_bytes())
                else:
                    client = StoreClient(api, prev["key_file"].parent)
                balance = client.check_balance(user)["value"]
                history = [(h["kind"], h.get("amount", h.get("total"))["value"]) for h in client.history(user)]
                same_ct = sha256(ctx.balance_ct(user, api)) == prev["balance_ct_sha256"]
                passed = (
                    same_ct and balance == prev["balance"] and history == prev["history"]
                    and within(balance, expected, bill_bound(100_000) + bill_bound(float(ctx.bill(2, 2, 1))))
                    and sha256(context) == prev["server_context_sha256"]
                    and sha256(prev["key_file"].read_bytes()) == prev["key_file_sha256"]
                )
                rows.append({
                    "profile": profile, "mode": mode, "balance_before": repr(prev["balance"]),
                    "balance_after": repr(balance), "balance_ciphertext_identical": same_ct,
                    "history_entries": len(history), "history_identical": history == prev["history"],
                    "server_context_unchanged": sha256(context) == prev["server_context_sha256"],
                    "local_key_file_unchanged": sha256(prev["key_file"].read_bytes()) == prev["key_file_sha256"],
                    **errors(expected, balance), "pass": passed,
                })
                ok &= passed
            after = client.topup(user, 1_000)["value"]
            follow = within(after, Decimal(str(expected)) + 1_000, 1e-2 + bill_bound(101_000))
            rows.append({"profile": profile, "mode": "topup_after_restart", **errors(Decimal(str(expected)) + 1000, after), "pass": follow})
            ok &= follow
    actual = (f"Kedua profil: saldo {expected:.2f} dan {len(before['balanced']['history'])} entri riwayat terbaca "
              "sama setelah restart, lewat impor maupun folder kunci lama; topup lanjutan berhasil.")
    return actual if ok else "Ada perbedaan setelah restart (lihat data).", ok, {"expected_balance": expected, "rows": rows}


@scenario(
    "U03", "Isolasi antarpengguna",
    "alice dan bob (balanced, kunci berbeda), carol (compact).",
    ["alice: topup 100000, beli produk 1 x2. bob: topup 30000, beli produk 2 x1 diskon 1.",
     "Dekripsi saldo masing-masing dengan kunci sendiri.",
     "bob mencoba mendekripsi ciphertext saldo alice (lewat klien, lalu langsung lewat TenSEAL tanpa pemeriksaan fingerprint).",
     "carol (parameter berbeda) mencoba memuat ciphertext alice.",
     "Kirim ciphertext nominal milik bob ke topup alice."],
    "Saldo tiap akun sesuai acuan; kunci bob tidak memulihkan saldo alice; server menolak ciphertext akun lain.",
)
def u03(ctx: Context):
    alice, bob, carol = ctx.client("u03-alice"), ctx.client("u03-bob"), ctx.client("u03-carol")
    alice.activate("u03-alice", "balanced"); bob.activate("u03-bob", "balanced"); carol.activate("u03-carol", "compact")
    alice.topup("u03-alice", 100_000); alice.transact("u03-alice", 1, 2, 0)
    bob.topup("u03-bob", 30_000); bob.transact("u03-bob", 2, 1, 1)
    ref_a = Decimal(100_000) - ctx.bill(1, 2, 0)
    ref_b = Decimal(30_000) - ctx.bill(2, 1, 1)
    val_a = alice.check_balance("u03-alice")["value"]
    val_b = bob.check_balance("u03-bob")["value"]
    alice_ct = ctx.balance_ct("u03-alice")
    bob_bundle, bob_local = keys(bob, "u03-bob")
    _, carol_local = keys(carol, "u03-carol")
    try:
        bob._decrypt(alice_ct, bob_bundle, bob_local)
        client_check = "tidak ditolak"
    except (FHEError, ValueError) as exc:
        client_check = f"ditolak: {exc}"
    raw_value = ts.ckks_vector_from(bob_local, strip_fingerprint(alice_ct)).decrypt(bob_local.secret_key())[0]
    try:
        carol_value = ts.ckks_vector_from(carol_local, strip_fingerprint(alice_ct)).decrypt(carol_local.secret_key())[0]
        carol_result = f"dimuat, hasil {carol_value!r}"
    except Exception as exc:  # noqa: BLE001 - record whatever the library does
        carol_value, carol_result = None, f"ditolak pustaka: {type(exc).__name__}: {exc}"
    before = sha256(alice_ct)
    status, body = http(ctx.api + "/topup", "POST", {"user_id": "u03-alice", "amount_ciphertext": bob._encrypt([5_000], bob_bundle)})
    unchanged = sha256(ctx.balance_ct("u03-alice")) == before
    hist = {u: ctx.history_len(u) for u in ("u03-alice", "u03-bob", "u03-carol")}
    bound_a = bill_bound(100_000) + bill_bound(float(ctx.bill(1, 2, 0)))
    bound_b = bill_bound(30_000) + bill_bound(float(ctx.bill(2, 1, 1)))
    recovered = abs(raw_value - float(ref_a)) <= bound_a
    ok = (within(val_a, ref_a, bound_a) and within(val_b, ref_b, bound_b) and client_check.startswith("ditolak")
          and not recovered and (carol_value is None or abs(carol_value - float(ref_a)) > bound_a)
          and status == 400 and unchanged and hist == {"u03-alice": 2, "u03-bob": 2, "u03-carol": 0})
    data = {
        "alice": errors(ref_a, val_a), "bob": errors(ref_b, val_b),
        "bob_client_decrypts_alice": client_check,
        "bob_secret_key_on_alice_ciphertext_raw": repr(raw_value),
        "carol_compact_on_alice_ciphertext": carol_result,
        "cross_account_topup": {"status": status, "body": body, "alice_balance_unchanged": unchanged},
        "history_lengths": hist,
    }
    actual = (f"Saldo alice ŷ={val_a:.4f} (acuan {ref_a}), bob ŷ={val_b:.4f} (acuan {ref_b}). Klien bob {client_check}. "
              f"Dekripsi langsung dengan kunci bob menghasilkan {raw_value:.3e}, bukan {ref_a}. Carol: {carol_result}. "
              f"Topup alice dengan ciphertext bob: HTTP {status}, saldo alice tidak berubah.")
    return actual, ok, data


@scenario(
    "U04", "Topup berulang",
    "Per profil: topup 100000; 2500.75; 0.5; 12345.678; 50000; 0.01; 999999.99.",
    ["Aktifkan akun.", "Lakukan tiap topup berurutan.", "Dekripsi saldo setelah tiap topup.",
     "Bandingkan dengan penjumlahan Decimal."],
    "Setiap |ŷ − y| ≤ 1e-3 + 1e-5 × Σ|nominal| sampai langkah itu.",
)
def u04(ctx: Context):
    amounts = ["100000", "2500.75", "0.5", "12345.678", "50000", "0.01", "999999.99"]
    rows, ok = [], True
    for profile in PROFILES:
        user = f"u04-{profile}"
        client = ctx.client(user)
        client.activate(user, profile)
        reference, bound = Decimal(0), ZERO_TOLERANCE
        for step, amount in enumerate(amounts, 1):
            value = client.topup(user, float(amount))["value"]
            reference += Decimal(amount)
            bound += RELATIVE_TOLERANCE * float(amount)
            passed = within(value, reference, bound)
            ok &= passed
            rows.append({"profile": profile, "step": step, "amount": amount, **errors(reference, value),
                         "bound": bound, "rounded_2dp": f"{value:.2f}", "pass": passed})
    worst = max(rows, key=lambda r: r["abs_error"])
    actual = (f"{len(rows)} topup lulus; galat absolut terbesar {worst['abs_error']:.3e} "
              f"({worst['profile']}, langkah {worst['step']}).")
    return actual, ok, {"rows": rows}


@scenario(
    "U05", "Transaksi dan riwayat",
    "Per profil: topup 500000 lalu 5 pembelian (tanpa diskon, 10%, potongan 5000, 15% + 2000, kuantitas desimal); "
    "ditambah contoh acuan spesifikasi 12500 x 2, d=0.1, k=500 pada evaluasi terisolasi.",
    ["Lakukan pembelian berurutan dan dekripsi tagihan serta saldo tiap langkah.",
     "GET /transactions lalu dekripsi seluruh riwayat (ID produk, kuantitas, ID diskon, tagihan).",
     "Contoh acuan: StoreService dalam proses yang sama dengan harga dan aturan diskon dari spesifikasi."],
    "Tagihan, saldo, dan isi riwayat sesuai acuan dalam toleransi; ID pulih tepat; contoh acuan ≈ 22000 dan 78000.",
)
def u05(ctx: Context):
    orders = [(1, 2, 0), (2, 4, 1), (3, 3, 2), (1, 2.5, 3), (2, 10, 3)]
    rows, history_rows, ok = [], [], True
    for profile in PROFILES:
        user = f"u05-{profile}"
        client = ctx.client(user)
        client.activate(user, profile)
        client.topup(user, 500_000)
        balance_ref, balance_bound = Decimal(500_000), ZERO_TOLERANCE + RELATIVE_TOLERANCE * 500_000
        for product, qty, discount in orders:
            result = client.transact(user, product, qty, discount)
            total_ref = ctx.bill(product, qty, discount)
            balance_ref -= total_ref
            balance_bound += RELATIVE_TOLERANCE * float(abs(total_ref))
            total_ok = within(result["total"]["value"], total_ref, bill_bound(float(total_ref)))
            balance_ok = within(result["balance"]["value"], balance_ref, balance_bound)
            ok &= total_ok and balance_ok
            rows.append({"profile": profile, "transaction_id": result["id"], "product_id": product, "quantity": qty,
                         "discount_id": discount, "total": errors(total_ref, result["total"]["value"]),
                         "balance": errors(balance_ref, result["balance"]["value"]),
                         "total_bound": bill_bound(float(total_ref)), "balance_bound": balance_bound,
                         "pass": total_ok and balance_ok})
        history = client.history(user)
        purchases = [h for h in history if h["kind"] == "transaction"]
        hist_ok = len(history) == 1 + len(orders) and len(purchases) == len(orders)
        for entry, (product, qty, discount) in zip(purchases, orders):
            total_ref = ctx.bill(product, qty, discount)
            entry_ok = (entry["product_id"] == product and entry["discount_id"] == discount
                        and abs(entry["quantity"] - qty) <= QUANTITY_TOLERANCE
                        and within(entry["total"]["value"], total_ref, bill_bound(float(total_ref))))
            hist_ok &= entry_ok
            history_rows.append({"profile": profile, "id": entry["id"], "product_id": entry["product_id"],
                                 "quantity_raw": repr(entry["quantity"]), "discount_id": entry["discount_id"],
                                 "total": errors(total_ref, entry["total"]["value"]),
                                 "metadata_preview": entry["metadata_preview"], "pass": entry_ok})
        ok &= hist_ok
    # Reference example from the specification (12500 x 2, d = 0.1, k = 500, starting balance 100000).
    adapter = TenSEALAdapter()
    reference_rows = []
    for name, params in PROFILES.items():
        service = StoreService(ctx.workdir / f"u05-ref-{name}.sqlite3", adapter)
        artifacts, secret = adapter.generate_public_artifacts(params)
        local = adapter.load_local_context(artifacts, secret)
        key = artifacts.context
        service.activate("ref", artifacts, adapter.serialize(adapter.encrypt(0, key)))
        service.topup("ref", adapter.serialize(adapter.encrypt(100_000, key)))
        result = service._transact(
            "ref", 12_500, adapter.serialize(adapter.encrypt(2, key)),
            adapter.serialize(adapter.encrypt_vector([0, 2, 0], key)), Discount("Acuan spesifikasi", 0.1, 500),
        )
        total = adapter.decrypt(adapter.deserialize(result["total"], key), local)[0]
        balance = adapter.decrypt(adapter.deserialize(result["balance"], key), local)[0]
        ref_ok = within(total, 22_000, bill_bound(22_000)) and within(balance, 78_000, bill_bound(100_000) + bill_bound(22_000))
        ok &= ref_ok
        reference_rows.append({"profile": name, "total": errors(22_000, total), "balance": errors(78_000, balance), "pass": ref_ok})
    worst = max(rows, key=lambda r: r["total"]["abs_error"])
    refs = ", ".join(f"{r['profile']}: t̂={float(r['total']['decrypted_raw']):.4f}, saldo={float(r['balance']['decrypted_raw']):.4f}" for r in reference_rows)
    actual = (f"{len(rows)} pembelian dan {len(history_rows)} entri riwayat sesuai acuan; ID pulih tepat; "
              f"galat tagihan terbesar {worst['total']['abs_error']:.3e} ({worst['profile']}). Contoh acuan → {refs}.")
    return actual, ok, {"purchases": rows, "history": history_rows, "spec_reference_example": reference_rows}


@scenario(
    "U06", "Saldo tidak mencukupi",
    "Per profil: topup 10000, lalu beli produk 1 x2 (tagihan 50000).",
    ["Lakukan pembelian dengan tagihan di atas saldo.", "Dekripsi saldo hasil transaksi dan GET /balance.",
     "Periksa aturan tampilan GUI (saldo ≤ −0.005 ditandai negatif)."],
    "Server tetap mengurangi saldo; klien mendapat saldo ≈ −40000 dan menandainya negatif; riwayat tercatat.",
)
def u06(ctx: Context):
    rows, ok = [], True
    for profile in PROFILES:
        user = f"u06-{profile}"
        client = ctx.client(user)
        client.activate(user, profile)
        client.topup(user, 10_000)
        result = client.transact(user, 1, 2, 0)
        reference = Decimal(10_000) - ctx.bill(1, 2, 0)
        value = client.check_balance(user)["value"]
        negative = value <= GUI_NEGATIVE_THRESHOLD
        passed = (negative and within(value, reference, bill_bound(10_000) + bill_bound(50_000))
                  and result["balance"]["value"] == value and ctx.history_len(user) == 2)
        ok &= passed
        rows.append({"profile": profile, **errors(reference, value), "flagged_negative": negative, "pass": passed})
    actual = "; ".join(f"{r['profile']}: ŷ={float(r['decrypted_raw']):.4f}, ditandai negatif" for r in rows)
    return actual, ok, {"rows": rows}


@scenario(
    "U07", "Batas kedalaman perkalian",
    "Per profil: x = Enc(1.5) dikalikan berulang dengan Enc(1.1) (ciphertext x ciphertext).",
    ["Catat chain index, bit modulus tersisa, dan log2 skala setelah tiap perkalian (auto relin + rescale TenSEAL).",
     "Lanjutkan sampai pustaka menolak atau galat melampaui toleransi.",
     "Ulangi di level SEAL tanpa rescale untuk melihat pertumbuhan skala.",
     "Catat level ciphertext tagihan pada alur Transact."],
    "Dua perkalian berhasil dalam toleransi; perkalian ketiga ditolak pustaka atau galatnya melampaui toleransi.",
)
def u07(ctx: Context):
    profiles, ok = {}, True
    for name, params in PROFILES.items():
        local = full_context(params)
        x = ts.ckks_vector(local, [1.5])
        stages = [{"multiplications": 0, **level_info(x, local), **errors(Decimal("1.5"), x.decrypt()[0])}]
        reference, current, rejected_at = Decimal("1.5"), x, None
        for depth in range(1, 5):
            reference *= Decimal("1.1")
            try:
                current = current * ts.ckks_vector(local, [1.1])
            except Exception as exc:  # noqa: BLE001
                stages.append({"multiplications": depth, "library_error": f"{type(exc).__name__}: {exc}"})
                rejected_at = depth
                break
            stage = {"multiplications": depth, **level_info(current, local), **errors(reference, current.decrypt()[0])}
            stage["within_tolerance"] = stage["rel_error"] <= RELATIVE_TOLERANCE
            stages.append(stage)
        # Without rescaling: multiply + relinearize only, at the SEAL level.
        seal = local.seal_context().data
        evaluator, decryptor, encoder = sealapi.Evaluator(seal), sealapi.Decryptor(seal, local.secret_key().data), sealapi.CKKSEncoder(seal)
        acc = ts.ckks_vector(local, [1.5]).ciphertext()[0]
        no_rescale, reference = [], Decimal("1.5")
        for depth in range(1, 4):
            reference *= Decimal("1.1")
            out = sealapi.Ciphertext()
            try:
                evaluator.multiply(acc, ts.ckks_vector(local, [1.1]).ciphertext()[0], out)
                evaluator.relinearize_inplace(out, local.relin_keys().data)
                plain = sealapi.Plaintext()
                decryptor.decrypt(out, plain)
                value = encoder.decode_double(plain)[0]
                no_rescale.append({"multiplications": depth, "log2_scale": round(__import__("math").log2(out.scale), 2), **errors(reference, value)})
                acc = out
            except Exception as exc:  # noqa: BLE001
                no_rescale.append({"multiplications": depth, "library_error": f"{type(exc).__name__}: {exc}"})
                break
        # Level of the bill on the real Transact path.
        enc = lambda v: ts.ckks_vector(local, [v])  # noqa: E731
        bill = enc(12_500) * enc(2) * enc(0.9) - enc(500)
        two_ok = all(s.get("within_tolerance", True) for s in stages[1:3]) and len(stages) >= 3 and "library_error" not in stages[2]
        third_fails = rejected_at == 3 or (len(stages) > 3 and not stages[3].get("within_tolerance", False))
        ok &= two_ok and third_fails
        profiles[name] = {
            "coeff_mod_bit_sizes": list(params.coeff_mod_bit_sizes), "log2_global_scale": __import__("math").log2(params.global_scale),
            "auto_rescale_stages": stages, "rejected_at_multiplication": rejected_at,
            "seal_without_rescale": no_rescale, "transact_bill_level": level_info(bill, local),
        }
    parts = []
    for n, p in profiles.items():
        text = f"{n}: 2 perkalian dalam toleransi (chain 3→1)"
        for stage in p["auto_rescale_stages"][3:]:
            if "library_error" in stage:
                text += f"; perkalian ke-{stage['multiplications']} ditolak ({stage['library_error']})"
            else:
                text += (f"; perkalian ke-{stage['multiplications']} TIDAK ditolak tetapi hasil rusak "
                         f"(ŷ={float(stage['decrypted_raw']):.4g}, acuan {stage['reference']})")
        parts.append(text)
    summary = "; ".join(parts)
    return summary, ok, profiles


@scenario(
    "U08", "Muatan dan ciphertext tidak valid",
    "Akun u08 (balanced) dengan saldo 1000; kumpulan muatan rusak; ciphertext dimanipulasi pada akun terpisah.",
    ["Kirim tiap muatan rusak ke endpoint terkait.", "Bandingkan hash ciphertext saldo dan jumlah riwayat sebelum/sesudah.",
     "Manipulasi byte: balik satu byte pada 40 posisi ciphertext dan periksa apakah masih dapat dimuat.",
     "Manipulasi homomorfik: tambahkan Enc_pk(1000000) ke ciphertext topup lalu kirim ke akun terpisah."],
    "Semua muatan rusak → HTTP 400 tanpa perubahan data. Ciphertext manipulasi yang masih valid diterima server (CKKS tanpa autentikasi).",
)
def u08(ctx: Context):
    user = "u08"
    client = ctx.client(user)
    client.activate(user, "balanced")
    client.topup(user, 1_000)
    bundle, local = keys(client, user)
    adapter = client.fhe
    valid = client._encrypt([5_000], bundle)
    raw = base64.b64decode(valid)
    fingerprint, body = raw[:32], raw[32:]
    other = ctx.client("u08-other")
    other.activate("u08-other", "balanced")
    other_bundle, _ = keys(other, "u08-other")
    meta = client._encrypt([1, 2, 0], bundle)
    b64 = lambda data: base64.b64encode(data).decode()  # noqa: E731
    cases = [
        ("JSON rusak", "/topup", None, b'{"user_id": "u08", '),
        ("Body kosong", "/topup", None, b""),
        ("Bukan objek JSON", "/topup", [1, 2], None),
        ("user_id hilang", "/topup", {"amount_ciphertext": valid}, None),
        ("user_id bukan string", "/topup", {"user_id": 123, "amount_ciphertext": valid}, None),
        ("amount_ciphertext hilang", "/topup", {"user_id": user}, None),
        ("amount_ciphertext berupa angka", "/topup", {"user_id": user, "amount_ciphertext": 5000}, None),
        ("Base64 tidak valid", "/topup", {"user_id": user, "amount_ciphertext": "@@tidak-base64@@"}, None),
        ("Base64 valid, bukan ciphertext", "/topup", {"user_id": user, "amount_ciphertext": b64(b"bukan ciphertext " * 8)}, None),
        ("Fingerprint benar, isi acak", "/topup", {"user_id": user, "amount_ciphertext": b64(fingerprint + os.urandom(512))}, None),
        ("Ciphertext terpotong", "/topup", {"user_id": user, "amount_ciphertext": b64(raw[: len(raw) // 2])}, None),
        ("Jumlah slot salah (3 slot)", "/topup", {"user_id": user, "amount_ciphertext": meta}, None),
        ("Ciphertext dari akun lain", "/topup", {"user_id": user, "amount_ciphertext": other._encrypt([5_000], other_bundle)}, None),
        ("balance_fingerprint bukan string", "/topup", {"user_id": user, "amount_ciphertext": valid, "balance_fingerprint": 1}, None),
        ("product_id berupa string", "/transact", {"user_id": user, "product_id": "1", "discount_id": 0, "quantity_ciphertext": valid, "metadata_ciphertext": meta}, None),
        ("Produk tidak dikenal", "/transact", {"user_id": user, "product_id": 99, "discount_id": 0, "quantity_ciphertext": valid, "metadata_ciphertext": meta}, None),
        ("Diskon tidak dikenal", "/transact", {"user_id": user, "product_id": 1, "discount_id": 99, "quantity_ciphertext": valid, "metadata_ciphertext": meta}, None),
        ("Metadata 1 slot", "/transact", {"user_id": user, "product_id": 1, "discount_id": 0, "quantity_ciphertext": valid, "metadata_ciphertext": valid}, None),
        ("Kuantitas Base64 tidak valid", "/transact", {"user_id": user, "product_id": 1, "discount_id": 0, "quantity_ciphertext": "%%%", "metadata_ciphertext": meta}, None),
        ("Aktivasi: konteks memuat secret key", "/activate", {"user_id": "u08-secret", "artifacts": {"parameter_profile": "balanced", "context": bundle.secret_context}, "initial_balance": valid}, None),
        ("Aktivasi: profil tidak dikenal", "/activate", {"user_id": "u08-profile", "artifacts": {"parameter_profile": "huge", "context": bundle.artifacts.context}, "initial_balance": valid}, None),
        ("Aktivasi: konteks rusak", "/activate", {"user_id": "u08-context", "artifacts": {"parameter_profile": "balanced", "context": "AAAA"}, "initial_balance": valid}, None),
        ("Aktivasi: field artifacts tidak dikenal", "/activate", {"user_id": "u08-field", "artifacts": {"parameter_profile": "balanced", "context": bundle.artifacts.context, "secret": "x"}, "initial_balance": valid}, None),
        ("Aktivasi: initial_balance hilang", "/activate", {"user_id": "u08-init", "artifacts": {"parameter_profile": "balanced", "context": bundle.artifacts.context}}, None),
    ]
    rows, ok = [], True
    for name, path, payload, raw_body in cases:
        before_ct, before_len = sha256(ctx.balance_ct(user)), ctx.history_len(user)
        status, response = http(ctx.api + path, "POST", payload, raw_body)
        unchanged = sha256(ctx.balance_ct(user)) == before_ct and ctx.history_len(user) == before_len
        if path == "/activate":
            new_user = payload["user_id"]
            unchanged &= http(f"{ctx.api}/balance?user_id={new_user}")[0] == 400
        passed = status == 400 and unchanged
        ok &= passed
        rows.append({"case": name, "endpoint": path, "status": status,
                     "error": response.get("error") if isinstance(response, dict) else response,
                     "data_unchanged": unchanged, "pass": passed})
    # Byte-level tampering: same loading checks as the server (fingerprint + TenSEAL load + slot count).
    positions = sorted({int(i * (len(body) - 1) / 39) for i in range(40)})
    flips, loadable = [], None
    for position in positions:
        tampered = bytearray(body)
        tampered[position] ^= 0xFF
        encoded = b64(fingerprint + bytes(tampered))
        try:
            vector = adapter.deserialize(encoded, bundle.artifacts.context)
            value = adapter.decrypt(vector, local)[0]
            flips.append({"offset": position, "loadable": True, "decrypted": repr(value)})
            loadable = loadable or (position, encoded, value)
        except Exception as exc:  # noqa: BLE001
            flips.append({"offset": position, "loadable": False, "error": f"{type(exc).__name__}: {exc}"})
    byte_server = None
    if loadable:
        target = ctx.client("u08-flip")
        target.activate("u08-flip", "balanced")
        t_bundle, _ = keys(target, "u08-flip")
        # Re-encrypt under the target account so only the byte flip differs.
        t_raw = base64.b64decode(target._encrypt([5_000], t_bundle))
        t_body = bytearray(t_raw[32:])
        t_body[loadable[0]] ^= 0xFF
        status, _ = http(ctx.api + "/topup", "POST", {"user_id": "u08-flip", "amount_ciphertext": b64(t_raw[:32] + bytes(t_body))})
        byte_server = {"status": status, "balance_after": repr(target.check_balance("u08-flip")["value"]) if status == 200 else None, "reference": "5000"}
    # Homomorphic tampering: anyone with the public context can shift a ciphertext.
    target = ctx.client("u08-homo")
    target.activate("u08-homo", "balanced")
    h_bundle, h_local = keys(target, "u08-homo")
    honest = target._encrypt([1_000], h_bundle)
    shifted = adapter.add(adapter.deserialize(honest, h_bundle.artifacts.context), adapter.encrypt(1_000_000, h_bundle.artifacts.context))
    status, _ = http(ctx.api + "/topup", "POST", {"user_id": "u08-homo", "amount_ciphertext": adapter.serialize(shifted)})
    homo = {"client_sent": "Enc(1000)", "server_received": "Enc(1000) ⊕ Enc_pk(1000000)", "status": status,
            "balance_after": repr(target.check_balance("u08-homo")["value"])}
    loadable_count = sum(f["loadable"] for f in flips)
    actual = (f"{sum(r['pass'] for r in rows)}/{len(rows)} muatan rusak → HTTP 400 tanpa perubahan data. "
              f"Balik 1 byte: {loadable_count}/{len(flips)} posisi masih dapat dimuat"
              + (f"; server menerima salah satunya (HTTP {byte_server['status']}, saldo {byte_server['balance_after']} vs acuan 5000)" if byte_server else "")
              + f". Manipulasi homomorfik diterima (HTTP {status}); saldo terdekripsi {float(homo['balance_after']):.2f}, bukan 1000.")
    return actual, ok, {"invalid_payloads": rows, "byte_flips": flips, "byte_flip_sent_to_server": byte_server, "homomorphic_tamper": homo}


@scenario(
    "U09", "Kunci evaluasi berbeda",
    "Evaluasi terisolasi tagihan 12500 x 2 x 0.9 − 500 (acuan 22000) di level SEAL, per profil.",
    ["Bangkitkan pasangan kunci A dan B dengan parameter sama.", "Enkripsi operand dengan pk_A.",
     "Evaluasi dua perkalian dengan relinearization memakai rk_A, lalu rk_B.", "Dekripsi dengan sk_A.",
     "Ulangi dengan rk dari profil lain (parameter berbeda)."],
    "rk_A menghasilkan ≈22000; rk_B tidak ditolak tetapi hasil tidak sesuai acuan; rk dengan parameter berbeda ditolak pustaka.",
)
def u09(ctx: Context):
    results, ok = {}, True
    contexts = {}
    for name, params in PROFILES.items():
        contexts[name] = [full_context(params), full_context(params)]
    for name, (ctx_a, ctx_b) in contexts.items():
        other_profile = next(p for p in contexts if p != name)
        seal = ctx_a.seal_context().data
        evaluator = sealapi.Evaluator(seal)
        decryptor = sealapi.Decryptor(seal, ctx_a.secret_key().data)
        encoder = sealapi.CKKSEncoder(seal)

        def evaluate(relin_keys) -> dict[str, Any]:
            enc = lambda v: ts.ckks_vector(ctx_a, [v]).ciphertext()[0]  # noqa: E731
            price, qty, factor, fixed = enc(12_500), enc(2), enc(0.9), enc(500)
            try:
                first = sealapi.Ciphertext()
                evaluator.multiply(price, qty, first)
                evaluator.relinearize_inplace(first, relin_keys)
                evaluator.rescale_to_next_inplace(first)
                evaluator.mod_switch_to_inplace(factor, first.parms_id())
                second = sealapi.Ciphertext()
                evaluator.multiply(first, factor, second)
                evaluator.relinearize_inplace(second, relin_keys)
                evaluator.rescale_to_next_inplace(second)
                evaluator.mod_switch_to_inplace(fixed, second.parms_id())
                fixed.scale = second.scale  # align scales (values differ by < 2^-20 relative)
                total = sealapi.Ciphertext()
                evaluator.sub(second, fixed, total)
                plain = sealapi.Plaintext()
                decryptor.decrypt(total, plain)
                return {"library_error": None, **errors(22_000, encoder.decode_double(plain)[0])}
            except Exception as exc:  # noqa: BLE001
                return {"library_error": f"{type(exc).__name__}: {exc}"}

        own = evaluate(ctx_a.relin_keys().data)
        foreign = evaluate(ctx_b.relin_keys().data)
        mismatched = evaluate(contexts[other_profile][0].relin_keys().data)
        passed = (own["library_error"] is None and own["abs_error"] <= bill_bound(22_000)
                  and (foreign["library_error"] is not None or foreign["abs_error"] > bill_bound(22_000))
                  and mismatched["library_error"] is not None)
        ok &= passed
        results[name] = {"rk_own": own, "rk_other_keypair_same_params": foreign,
                         f"rk_from_{other_profile}_profile": mismatched, "pass": passed}
    actual = "; ".join(
        f"{n}: rk_A → {float(r['rk_own']['decrypted_raw']):.4f}; rk_B tidak ditolak, hasil "
        f"{float(r['rk_other_keypair_same_params']['decrypted_raw']):.3e}; rk profil lain ditolak"
        for n, r in results.items())
    return actual, ok, results


@scenario(
    "U10", "Akun belum aktif",
    "user_id 'ghost' yang belum pernah diaktifkan.",
    ["GET /balance, POST /topup, POST /transact, GET /transactions untuk 'ghost'.",
     "Periksa tabel accounts dan transactions di basis data.", "Panggil cek saldo dari klien tanpa berkas kunci."],
    "Server mengembalikan HTTP 400 (pilihan yang didokumentasikan di README) dan tidak membuat data apa pun.",
)
def u10(ctx: Context):
    helper = ctx.client("u10-helper")
    helper.activate("u10-helper", "balanced")
    bundle, _ = keys(helper, "u10-helper")
    ciphertext = helper._encrypt([1_000], bundle)
    meta = helper._encrypt([1, 1, 0], bundle)
    calls = [
        ("GET /balance", "GET", "/balance?user_id=ghost", None),
        ("POST /topup", "POST", "/topup", {"user_id": "ghost", "amount_ciphertext": ciphertext}),
        ("POST /transact", "POST", "/transact", {"user_id": "ghost", "product_id": 1, "discount_id": 0, "quantity_ciphertext": ciphertext, "metadata_ciphertext": meta}),
        ("GET /transactions", "GET", "/transactions?user_id=ghost", None),
    ]
    rows = []
    for name, method, path, payload in calls:
        status, body = http(ctx.api + path, method, payload)
        rows.append({"call": name, "status": status, "body": body})
    with sqlite3.connect(ctx.database) as db:
        accounts = db.execute("SELECT COUNT(*) FROM accounts WHERE user_id='ghost'").fetchone()[0]
        history = db.execute("SELECT COUNT(*) FROM transactions WHERE user_id='ghost'").fetchone()[0]
    try:
        ctx.client("u10-ghost").check_balance("ghost")
        client_message = "tidak ada pesan"
    except ValueError as exc:
        client_message = str(exc)
    ok = all(r["status"] == 400 for r in rows) and accounts == 0 and history == 0
    actual = (", ".join(f"{r['call']} → {r['status']}" for r in rows)
              + f"; baris basis data untuk ghost: {accounts} akun, {history} riwayat. Klien: \"{client_message}\"")
    return actual, ok, {"calls": rows, "db_accounts": accounts, "db_transactions": history, "client_message": client_message}


# ---------------------------------------------------------------------------
def numeric_fields(payload: Any, path: str = "") -> list[str]:
    """List numeric values in a request payload (only public IDs are allowed)."""
    found = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            found += numeric_fields(value, f"{path}.{key}" if path else key)
    elif isinstance(payload, list):
        for i, value in enumerate(payload):
            found += numeric_fields(value, f"{path}[{i}]")
    elif isinstance(payload, (int, float)) and not isinstance(payload, bool):
        found.append(path)
    return found


def json_examples(ctx: Context) -> dict[str, Any]:
    examples, numeric = {}, set()
    for recorder in ctx.recorders:
        for entry in recorder.log:
            endpoint = entry["path"].split("?")[0]
            if entry["request"]:
                numeric.update(numeric_fields(entry["request"]))
            if endpoint not in examples:
                examples[endpoint] = {"request": short(entry["request"]), "response": short(entry["response"])}
    return {
        "note": "Base64 dipotong untuk keterbacaan; panjang aslinya dicantumkan.",
        "numeric_fields_in_requests": sorted(numeric),
        "allowed_plain_fields": ["product_id", "discount_id"],
        "examples": examples,
    }


def markdown(results: list[dict[str, Any]]) -> str:
    lines = [
        "# Hasil skenario U01–U10", "",
        f"Toleransi (ditetapkan sebelum pengujian): Enc(0) dan nilai segar ≤ {ZERO_TOLERANCE}; "
        f"setiap topup/pembelian menambah batas sebesar {RELATIVE_TOLERANCE} × |nominal|; "
        f"kuantitas ≤ {QUANTITY_TOLERANCE}; pembulatan ID ≤ {ID_TOLERANCE}.", "",
        "| ID | Kategori | Status | Hasil aktual |", "| --- | --- | --- | --- |",
    ]
    for r in results:
        text = r["aktual"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {r['id']} | {r['kategori']} | {r['status']} | {text} |")
    return "\n".join(lines) + "\n"


def main(selected: list[str]) -> int:
    chosen = [sid for sid in SCENARIOS if not selected or sid in selected]
    OUT.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="if4020-harness-") as directory:
        workdir = Path(directory)
        database = workdir / "store.sqlite3"
        with server_process(database) as api:
            ctx = Context(workdir, api, database)
            for sid in chosen:
                spec = SCENARIOS[sid]
                started = time.perf_counter()
                try:
                    actual, passed, data = spec["fn"](ctx)
                    status = "LULUS" if passed else "GAGAL"
                except Exception:  # noqa: BLE001
                    actual, passed, data = "Eksekusi gagal: " + traceback.format_exc(limit=3), False, {}
                    status = "ERROR"
                record = {k: v for k, v in spec.items() if k != "fn"}
                record.update({"aktual": actual, "status": status, "durasi_s": round(time.perf_counter() - started, 2), "data": data})
                write_json(OUT / f"{sid}.json", record)
                results.append(record)
                print(f"{sid} {status:5} {actual[:160]}", flush=True)
            write_json(OUT / "json_examples.json", json_examples(ctx))
    summary = [{k: r[k] for k in ("id", "kategori", "status", "aktual", "durasi_s")} for r in results]
    if not selected:
        write_json(OUT / "summary.json", {"environment": environment(), "results": summary})
        (OUT / "summary.md").write_text(markdown(results), encoding="utf-8")
    return 0 if all(r["status"] == "LULUS" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
