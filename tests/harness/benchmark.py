"""Performance and artifact-size benchmark for both CKKS profiles.

Usage (from the repository root):
    uv run --locked python tests/harness/benchmark.py                 # both profiles
    uv run --locked python tests/harness/benchmark.py --profile compact

Each metric runs WARMUP_RUNS (5) unrecorded iterations, then MEASURED_RUNS (30)
recorded ones, timed with time.perf_counter_ns (monotonic). Inputs and the
sequence of operations are identical for both profiles.

Output in tests/results/benchmark/:
    raw_timings_<profile>.csv   every recorded sample in nanoseconds
    sizes_<profile>.csv         serialized artifact sizes (binary and Base64)
    summary_<profile>.json      median, P95 (nearest-rank), min, max, mean
    summary.md                  tables for the report (written after both profiles)
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tenseal as ts  # noqa: E402
import tenseal.sealapi as sealapi  # noqa: E402

from common import (  # noqa: E402
    MEASURED_RUNS, RESULTS, WARMUP_RUNS, b64_size, environment, http, median, server_process,
    summarize_ms, write_csv, write_json,
)
from if4020_fhe_store.client import StoreClient  # noqa: E402
from if4020_fhe_store.config import PROFILES  # noqa: E402
from if4020_fhe_store.tenseal_backend import TenSEALAdapter  # noqa: E402

OUT = RESULTS / "benchmark"

# Same inputs for both profiles.
TOPUP_AMOUNT = 12_345.67
PRICE, QUANTITY, RATE, FIXED = 12_500, 2, 0.1, 500   # specification reference example
METADATA = [2, 1, 0]                                 # product 2, quantity 1, no discount
E2E_PRODUCT, E2E_QUANTITY, E2E_DISCOUNT = 2, 1, 1
INITIAL_BALANCE = 1_000_000

DESCRIPTIONS = {
    "keygen.total": "generate_public_artifacts: parameter, sk, pk, rk + serialisasi konteks publik dan privat",
    "keygen.context_sk_pk": "ts.context(): parameter SEAL, kunci rahasia, kunci publik",
    "keygen.relin_keys": "generate_relin_keys()",
    "keygen.serialize": "serialisasi konteks publik (pk+rk) dan privat (sk) ke bytes",
    "client.encrypt_scalar": "encode + enkripsi 1 slot (satu pemanggilan ts.ckks_vector)",
    "client.encrypt_metadata": "encode + enkripsi 3 slot metadata",
    "client.serialize_b64": "serialisasi ciphertext + fingerprint + Base64",
    "client.deserialize_b64": "Base64 decode + cek fingerprint + muat ciphertext",
    "client.decrypt_fresh": "dekripsi + decode ciphertext level awal",
    "client.decrypt_after_transact": "dekripsi + decode ciphertext saldo setelah Transact (level 1)",
    "server.deserialize": "muat ciphertext dari Base64 di server (cek fingerprint + TenSEAL load)",
    "server.topup_add": "Add saldo level awal + nominal",
    "server.topup_add_modswitch": "Add saldo level 1 + nominal level awal (auto mod switch)",
    "server.encrypt_price": "server mengenkripsi harga dengan pk akun",
    "server.encrypt_factor": "server mengenkripsi (1 − d) dengan pk akun",
    "server.encrypt_fixed": "server mengenkripsi potongan tetap dengan pk akun",
    "server.mult1_auto": "Mult harga × kuantitas (TenSEAL: multiply + relinearize + rescale)",
    "server.mult2_auto": "Mult subtotal × (1 − d) (TenSEAL: mod switch operand + multiply + relinearize + rescale)",
    "server.sub_fixed": "Sub potongan tetap (auto mod switch + penyelarasan skala)",
    "server.sub_balance": "Sub saldo − tagihan (auto mod switch)",
    "server.transact_eval": "3 enkripsi katalog, 2 Mult dan 2 Sub atas ciphertext saldo dan kuantitas yang sudah disiapkan",
    "seal.multiply_l3": "SEAL Evaluator.multiply pada level 3 (tanpa relin/rescale)",
    "seal.relinearize_l3": "SEAL relinearize_inplace pada level 3",
    "seal.rescale_l3": "SEAL rescale_to_next_inplace dari level 3",
    "seal.mod_switch": "SEAL mod_switch_to_inplace operand (1 − d) ke level 2",
    "seal.multiply_l2": "SEAL multiply pada level 2",
    "seal.relinearize_l2": "SEAL relinearize_inplace pada level 2",
    "seal.rescale_l2": "SEAL rescale_to_next_inplace dari level 2",
    "e2e.topup": "enkripsi klien → POST /topup (HTTP + SQLite) → dekripsi saldo",
    "e2e.transact": "enkripsi kuantitas + metadata → POST /transact (HTTP + SQLite) → dekripsi tagihan dan saldo",
    "e2e.topup_app": "StoreClient.topup: + GET /balance dan dekripsi untuk cek batas, fingerprint saldo",
    "e2e.transact_app": "StoreClient.transact: + GET /catalog, GET /balance, cek batas, fingerprint saldo",
}


def full_context(params) -> ts.Context:
    context = ts.context(ts.SCHEME_TYPE.CKKS, params.poly_modulus_degree,
                         coeff_mod_bit_sizes=list(params.coeff_mod_bit_sizes), n_threads=1)
    context.global_scale = params.global_scale
    context.generate_relin_keys()
    return context


class Recorder:
    def __init__(self, profile: str, runs: int, warmup: int) -> None:
        self.profile, self.runs, self.warmup = profile, runs, warmup
        self.raw: list[dict[str, Any]] = []
        self.summary: dict[str, Any] = {}

    def measure(self, metric: str, operation: Callable[[Any], Any], setup: Callable[[], Any] | None = None) -> None:
        samples = []
        for iteration in range(self.warmup + self.runs):
            argument = setup() if setup else None
            start = time.perf_counter_ns()
            operation(argument)
            elapsed = time.perf_counter_ns() - start
            if iteration >= self.warmup:
                samples.append(elapsed)
                self.raw.append({"profile": self.profile, "metric": metric,
                                 "run": iteration - self.warmup + 1, "ns": elapsed})
        self.summary[metric] = {**summarize_ms(samples), "covers": DESCRIPTIONS[metric]}
        print(f"  {metric:32} median {self.summary[metric]['median_ms']:9.3f} ms   p95 {self.summary[metric]['p95_ms']:9.3f} ms", flush=True)


def bench_keygen(rec: Recorder, params, adapter: TenSEALAdapter) -> None:
    rec.measure("keygen.total", lambda _: adapter.generate_public_artifacts(params))
    rec.measure("keygen.context_sk_pk", lambda _: ts.context(
        ts.SCHEME_TYPE.CKKS, params.poly_modulus_degree, coeff_mod_bit_sizes=list(params.coeff_mod_bit_sizes), n_threads=1))

    def bare():
        context = ts.context(ts.SCHEME_TYPE.CKKS, params.poly_modulus_degree,
                             coeff_mod_bit_sizes=list(params.coeff_mod_bit_sizes), n_threads=1)
        context.global_scale = params.global_scale
        return context
    rec.measure("keygen.relin_keys", lambda c: c.generate_relin_keys(), bare)
    full = full_context(params)
    rec.measure("keygen.serialize", lambda _: (
        full.serialize(save_secret_key=False, save_galois_keys=False),
        full.serialize(save_secret_key=True, save_galois_keys=False, save_relin_keys=False)))


def bench_crypto(rec: Recorder, params, adapter: TenSEALAdapter) -> dict[str, Any]:
    artifacts, secret = adapter.generate_public_artifacts(params)
    key = artifacts.context
    local = adapter.load_local_context(artifacts, secret)
    public = ts.context_from(base64.b64decode(key), n_threads=1)
    fresh = adapter.encrypt(TOPUP_AMOUNT, key)
    fresh_b64 = adapter.serialize(fresh)

    # Client side (no network).
    rec.measure("client.encrypt_scalar", lambda _: ts.ckks_vector(public, [TOPUP_AMOUNT]))
    rec.measure("client.encrypt_metadata", lambda _: ts.ckks_vector(public, METADATA))
    rec.measure("client.serialize_b64", lambda _: adapter.serialize(fresh))
    rec.measure("client.deserialize_b64", lambda _: adapter.deserialize(fresh_b64, key))
    rec.measure("client.decrypt_fresh", lambda _: fresh.vector.decrypt(local.secret_key()))

    # Server side: the same operations StoreService performs, without DB or HTTP.
    enc = lambda value: adapter.encrypt(value, key)  # noqa: E731
    balance0 = enc(INITIAL_BALANCE)

    def transact_eval(balance, quantity):
        price, factor, fixed = enc(PRICE), enc(1 - RATE), enc(FIXED)
        total = adapter.subtract(adapter.multiply(adapter.multiply(price, quantity), factor), fixed)
        return total, adapter.subtract(balance, total)

    total, balance_after = transact_eval(balance0, enc(QUANTITY))
    rec.measure("client.decrypt_after_transact", lambda _: balance_after.vector.decrypt(local.secret_key()))
    rec.measure("server.deserialize", lambda _: adapter.deserialize(fresh_b64, key))
    # Operands are rebuilt outside the timed region because auto mod switching may
    # change an operand in place.
    rec.measure("server.topup_add", lambda ops: adapter.add(*ops), lambda: (enc(INITIAL_BALANCE), enc(TOPUP_AMOUNT)))
    rec.measure("server.topup_add_modswitch", lambda ops: adapter.add(*ops),
                lambda: (transact_eval(enc(INITIAL_BALANCE), enc(QUANTITY))[1], enc(TOPUP_AMOUNT)))
    rec.measure("server.encrypt_price", lambda _: enc(PRICE))
    rec.measure("server.encrypt_factor", lambda _: enc(1 - RATE))
    rec.measure("server.encrypt_fixed", lambda _: enc(FIXED))
    rec.measure("server.mult1_auto", lambda ops: adapter.multiply(*ops), lambda: (enc(PRICE), enc(QUANTITY)))
    rec.measure("server.mult2_auto", lambda ops: adapter.multiply(*ops),
                lambda: (adapter.multiply(enc(PRICE), enc(QUANTITY)), enc(1 - RATE)))
    rec.measure("server.sub_fixed", lambda ops: adapter.subtract(*ops),
                lambda: (adapter.multiply(adapter.multiply(enc(PRICE), enc(QUANTITY)), enc(1 - RATE)), enc(FIXED)))
    rec.measure("server.sub_balance", lambda ops: adapter.subtract(*ops),
                lambda: (enc(INITIAL_BALANCE), transact_eval(enc(0), enc(QUANTITY))[0]))
    rec.measure("server.transact_eval", lambda ops: transact_eval(*ops),
                lambda: (enc(INITIAL_BALANCE), enc(QUANTITY)))

    # SEAL-level breakdown of one Mult (multiply / relinearize / rescale separately).
    full = full_context(params)
    seal = full.seal_context().data
    evaluator, relin = sealapi.Evaluator(seal), full.relin_keys().data
    raw = lambda value: ts.ckks_vector(full, [value]).ciphertext()[0]  # noqa: E731

    def product(left, right):
        out = sealapi.Ciphertext()
        evaluator.multiply(left, right, out)
        return out

    def level3_product():
        return product(raw(PRICE), raw(QUANTITY))

    def level3_relinearized():
        out = level3_product()
        evaluator.relinearize_inplace(out, relin)
        return out

    def level2_operands():
        first = level3_relinearized()
        evaluator.rescale_to_next_inplace(first)
        factor = raw(1 - RATE)
        evaluator.mod_switch_to_inplace(factor, first.parms_id())
        return first, factor

    rec.measure("seal.multiply_l3", lambda ops: product(*ops), lambda: (raw(PRICE), raw(QUANTITY)))
    rec.measure("seal.relinearize_l3", lambda c: evaluator.relinearize_inplace(c, relin), level3_product)
    rec.measure("seal.rescale_l3", lambda c: evaluator.rescale_to_next_inplace(c), level3_relinearized)

    def level2_target():
        first = level3_relinearized()
        evaluator.rescale_to_next_inplace(first)
        return raw(1 - RATE), first.parms_id()
    rec.measure("seal.mod_switch", lambda ops: evaluator.mod_switch_to_inplace(*ops), level2_target)
    rec.measure("seal.multiply_l2", lambda ops: product(*ops), level2_operands)

    def level2_product():
        return product(*level2_operands())
    rec.measure("seal.relinearize_l2", lambda c: evaluator.relinearize_inplace(c, relin), level2_product)

    def level2_relinearized():
        out = level2_product()
        evaluator.relinearize_inplace(out, relin)
        return out
    rec.measure("seal.rescale_l2", lambda c: evaluator.rescale_to_next_inplace(c), level2_relinearized)
    return {"artifacts": artifacts, "secret": secret, "local": local, "fresh": fresh,
            "total": total, "balance_after": balance_after, "balance0": balance0, "full": full}


def bench_e2e(rec: Recorder, profile: str, adapter: TenSEALAdapter, workdir: Path) -> None:
    with server_process(workdir / f"bench-{profile}.sqlite3") as api:
        client = StoreClient(api, workdir / f"keys-{profile}")
        user = f"bench-{profile}"
        client.activate(user, profile)
        client.topup(user, INITIAL_BALANCE)
        bundle, local = client._load_account(user)
        key = bundle.artifacts.context

        def decrypt(encoded):
            return adapter.decrypt(adapter.deserialize(encoded, key), local)[0]

        def topup(_):
            amount = adapter.serialize(adapter.encrypt(TOPUP_AMOUNT, key))
            status, body = http(api + "/topup", "POST", {"user_id": user, "amount_ciphertext": amount})
            assert status == 200, body
            return decrypt(body["balance"])

        def transact(_):
            quantity = adapter.serialize(adapter.encrypt(E2E_QUANTITY, key))
            metadata = adapter.serialize(adapter.encrypt_vector([E2E_PRODUCT, E2E_QUANTITY, E2E_DISCOUNT], key))
            status, body = http(api + "/transact", "POST", {
                "user_id": user, "product_id": E2E_PRODUCT, "discount_id": E2E_DISCOUNT,
                "quantity_ciphertext": quantity, "metadata_ciphertext": metadata})
            assert status == 200, body
            return decrypt(body["total"]), decrypt(body["balance"])

        rec.measure("e2e.topup", topup)
        rec.measure("e2e.transact", transact)
        rec.measure("e2e.topup_app", lambda _: client.topup(user, TOPUP_AMOUNT))
        rec.measure("e2e.transact_app", lambda _: client.transact(user, E2E_PRODUCT, E2E_QUANTITY, E2E_DISCOUNT))


def sizes(profile: str, params, adapter: TenSEALAdapter, state: dict[str, Any], workdir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    def add(artifact: str, binary: int, base64_len: int | None, note: str) -> None:
        b64 = base64_len if base64_len is not None else b64_size(binary)
        rows.append({"profile": profile, "artifact": artifact, "binary_bytes": binary, "binary_kib": round(binary / 1024, 2),
                     "base64_bytes": b64, "base64_kib": round(b64 / 1024, 2), "note": note})

    full = state["full"]
    none = dict(save_public_key=False, save_secret_key=False, save_galois_keys=False, save_relin_keys=False)
    params_only = len(full.serialize(**none))
    with_pk = len(full.serialize(**{**none, "save_public_key": True}))
    with_rk = len(full.serialize(**{**none, "save_relin_keys": True}))
    with_sk = len(full.serialize(**{**none, "save_secret_key": True}))
    add("parameter (konteks tanpa kunci)", params_only, None, "TenSEAL Context.serialize tanpa kunci apa pun")
    add("public key (pk)", with_pk - params_only, None, "selisih serialisasi konteks dengan dan tanpa pk")
    add("relinearization key (rk)", with_rk - params_only, None, "selisih serialisasi konteks dengan dan tanpa rk")
    add("secret key (sk)", with_sk - params_only, None, "selisih serialisasi; tidak pernah dikirim")
    for name, obj in (("pk (SEAL save)", full.public_key().data), ("rk (SEAL save)", full.relin_keys().data),
                      ("sk (SEAL save)", full.secret_key().data)):
        path = workdir / f"{profile}-{name[:2]}.bin"
        obj.save(str(path))
        add(name, path.stat().st_size, None, "serialisasi native SEAL (kompresi zstd bawaan)")
    public_b64 = state["artifacts"].context
    add("konteks publik (parameter + pk + rk), dikirim saat Activate", len(base64.b64decode(public_b64)), len(public_b64),
        "artifacts.context pada POST /activate dan tabel accounts")
    add("konteks privat lokal (parameter + pk + sk)", len(base64.b64decode(state["secret"])), len(state["secret"]),
        "secret_context dalam berkas kunci klien")
    from if4020_fhe_store.client import KeyBundle
    bundle = KeyBundle(f"bench-{profile}", state["artifacts"], state["secret"]).export()
    add("berkas ekspor if4020-keys.json", len(bundle), len(bundle), "JSON berisi dua konteks Base64; ukuran berkas apa adanya")

    key = public_b64
    ciphertexts = {
        "ciphertext nominal / kuantitas (1 slot, level 3)": lambda: adapter.encrypt(TOPUP_AMOUNT, key),
        "ciphertext metadata (3 slot, level 3)": lambda: adapter.encrypt_vector(METADATA, key),
        "ciphertext saldo awal Enc(0) (level 3)": lambda: adapter.encrypt(0, key),
        "ciphertext saldo setelah Topup (level 3)": lambda: adapter.add(state["balance0"], adapter.encrypt(TOPUP_AMOUNT, key)),
        "ciphertext total tagihan (level 1)": lambda: state["total"],
        "ciphertext saldo setelah Transact (level 1)": lambda: state["balance_after"],
    }
    for name, make in ciphertexts.items():
        samples = []
        for _ in range(5):
            encoded = adapter.serialize(make())
            samples.append((len(base64.b64decode(encoded)), len(encoded)))
        binary = int(median([s[0] for s in samples]))
        b64 = int(median([s[1] for s in samples]))
        spread = f"min {min(s[0] for s in samples)}, max {max(s[0] for s in samples)} B dari 5 sampel"
        add(name, binary, b64, "32 B fingerprint + serialisasi TenSEAL; " + spread)
    return rows


def run_profile(profile: str, runs: int, warmup: int, workdir: Path) -> dict[str, Any]:
    params = PROFILES[profile]
    adapter = TenSEALAdapter()
    rec = Recorder(profile, runs, warmup)
    print(f"[{profile}] keygen", flush=True)
    bench_keygen(rec, params, adapter)
    print(f"[{profile}] client and server crypto", flush=True)
    state = bench_crypto(rec, params, adapter)
    print(f"[{profile}] end-to-end", flush=True)
    bench_e2e(rec, profile, adapter, workdir)
    size_rows = sizes(profile, params, adapter, state, workdir)
    write_csv(OUT / f"raw_timings_{profile}.csv", rec.raw)
    write_csv(OUT / f"sizes_{profile}.csv", size_rows)
    result = {
        "profile": profile,
        "parameters": {"poly_modulus_degree": params.poly_modulus_degree,
                       "coeff_mod_bit_sizes": list(params.coeff_mod_bit_sizes),
                       "global_scale": f"2^{round(math.log2(params.global_scale))}"},
        "warmup_runs": warmup, "measured_runs": runs,
        "inputs": {"topup": TOPUP_AMOUNT, "bill": [PRICE, QUANTITY, RATE, FIXED], "e2e_order": [E2E_PRODUCT, E2E_QUANTITY, E2E_DISCOUNT]},
        "environment": environment(), "timings": rec.summary, "sizes": size_rows,
    }
    write_json(OUT / f"summary_{profile}.json", result)
    return result


def markdown(results: dict[str, dict[str, Any]]) -> str:
    profiles = list(results)
    env = next(iter(results.values()))["environment"]
    lines = ["# Hasil benchmark", "",
             f"Lingkungan: {env['cpu']} ({env['logical_cpus']} CPU logis, {env['memory_gib']} GiB), {env['os']}, "
             f"Python {env['python']}, TenSEAL {env['tenseal']}, 1 thread. Pemanasan {WARMUP_RUNS}x, diukur {MEASURED_RUNS}x, "
             "time.perf_counter_ns. P95 = nearest-rank (posisi ⌈0,95n⌉ pada data terurut).", "",
             "## Waktu (ms)", "",
             "| Metrik | " + " | ".join(f"{p} median | {p} P95" for p in profiles) + " | Cakupan |",
             "| --- | " + " | ".join("---: | ---:" for _ in profiles) + " | --- |"]
    for metric in DESCRIPTIONS:
        if not all(metric in results[p]["timings"] for p in profiles):
            continue
        cells = " | ".join(f"{results[p]['timings'][metric]['median_ms']:.3f} | {results[p]['timings'][metric]['p95_ms']:.3f}" for p in profiles)
        lines.append(f"| `{metric}` | {cells} | {DESCRIPTIONS[metric]} |")
    lines += ["", "## Ukuran artefak", "",
              "| Artefak | " + " | ".join(f"{p} biner (B) | {p} Base64 (B)" for p in profiles) + " |",
              "| --- | " + " | ".join("---: | ---:" for _ in profiles) + " |"]
    names = [row["artifact"] for row in results[profiles[0]]["sizes"]]
    for name in names:
        cells = []
        for p in profiles:
            row = next(r for r in results[p]["sizes"] if r["artifact"] == name)
            cells.append(f"{row['binary_bytes']:,} ({row['binary_kib']} KiB) | {row['base64_bytes']:,} ({row['base64_kib']} KiB)")
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=list(PROFILES), action="append")
    parser.add_argument("--runs", type=int, default=MEASURED_RUNS)
    parser.add_argument("--warmup", type=int, default=WARMUP_RUNS)
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="if4020-bench-") as directory:
        for profile in args.profile or list(PROFILES):
            run_profile(profile, args.runs, args.warmup, Path(directory))
    available = {p: json.loads((OUT / f"summary_{p}.json").read_text(encoding="utf-8"))
                 for p in PROFILES if (OUT / f"summary_{p}.json").exists()}
    if len(available) == len(PROFILES):
        (OUT / "summary.md").write_text(markdown(available), encoding="utf-8")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONHASHSEED", "0")
    main()
