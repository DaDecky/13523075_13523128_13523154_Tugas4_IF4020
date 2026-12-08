"""Compare CKKS SIMD batch totals with scalar totals using the same methodology as benchmark.py.

Usage (from the repository root):
    uv run --locked python tests/harness/batch_benchmark.py

Both paths process the same eight orders and quantities with 5 warmup runs and
30 measured runs per profile using time.perf_counter_ns (monotonic):
  - evaluation_ms: pure server homomorphic evaluation (catalog encrypt + 2 ct*ct
    multiplications with auto relin/rescale + 1 ct-ct subtraction), excluding
    client encryption, serialization, HTTP, and SQLite.
  - end_to_end_ms: real client-to-server HTTP flow against a separate server
    process (encrypt -> POST /batch-transact vs 8x POST /transact -> decrypt).
  - sizes: serialized binary and Base64 sizes of request and response ciphertexts.
"""
from __future__ import annotations

import base64
import os
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (  # noqa: E402
    MEASURED_RUNS, RESULTS, WARMUP_RUNS, bill_bound, environment, errors, http, median,
    server_process, summarize_ms, write_csv, write_json,
)
from if4020_fhe_store.catalog import DISCOUNTS, PRODUCTS  # noqa: E402
from if4020_fhe_store.client import StoreClient  # noqa: E402
from if4020_fhe_store.config import PROFILES  # noqa: E402
from if4020_fhe_store.tenseal_backend import TenSEALAdapter  # noqa: E402

OUT = RESULTS / "benchmarking"
ORDERS = [
    {"product_id": 1, "discount_id": 0},
    {"product_id": 2, "discount_id": 1},
    {"product_id": 3, "discount_id": 2},
    {"product_id": 1, "discount_id": 3},
    {"product_id": 2, "discount_id": 3},
    {"product_id": 3, "discount_id": 0},
    {"product_id": 1, "discount_id": 1},
    {"product_id": 2, "discount_id": 2},
]
QUANTITIES = [2, 4, 3, 2.5, 10, 3, 1, 4]


def reference_bills() -> list[Decimal]:
    refs = []
    for order, qty in zip(ORDERS, QUANTITIES):
        p = Decimal(str(PRODUCTS[order["product_id"]].price))
        d = DISCOUNTS[order["discount_id"]]
        refs.append(p * Decimal(str(qty)) * (1 - Decimal(str(d.rate))) - Decimal(str(d.fixed)))
    return refs


def eval_batch_server(adapter: TenSEALAdapter, key: str, quantity_ct):
    prices = adapter.encrypt_vector([PRODUCTS[o["product_id"]].price for o in ORDERS], key)
    factors = adapter.encrypt_vector([1 - DISCOUNTS[o["discount_id"]].rate for o in ORDERS], key)
    fixed = adapter.encrypt_vector([DISCOUNTS[o["discount_id"]].fixed for o in ORDERS], key)
    return adapter.subtract(adapter.multiply(adapter.multiply(prices, quantity_ct), factors), fixed)


def eval_scalar_server(adapter: TenSEALAdapter, key: str, quantity_cts: list):
    totals = []
    for order, q_ct in zip(ORDERS, quantity_cts):
        p = adapter.encrypt(PRODUCTS[order["product_id"]].price, key)
        f = adapter.encrypt(1 - DISCOUNTS[order["discount_id"]].rate, key)
        k = adapter.encrypt(DISCOUNTS[order["discount_id"]].fixed, key)
        totals.append(adapter.subtract(adapter.multiply(adapter.multiply(p, q_ct), f), k))
    return totals


def run_profile(profile: str, workdir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    adapter = TenSEALAdapter()
    refs = reference_bills()
    raw_rows: list[dict[str, Any]] = []

    # 1. Pure server evaluation (no client encryption, serialization, HTTP, or DB).
    artifacts, secret = adapter.generate_public_artifacts(PROFILES[profile])
    local = adapter.load_local_context(artifacts, secret)
    key = artifacts.context

    batch_eval_ns: list[int] = []
    scalar_eval_ns: list[int] = []

    for i in range(WARMUP_RUNS + MEASURED_RUNS):
        q_batch = adapter.encrypt_vector(QUANTITIES, key)
        started = time.perf_counter_ns()
        batch_ct = eval_batch_server(adapter, key, q_batch)
        elapsed = time.perf_counter_ns() - started
        if i >= WARMUP_RUNS:
            batch_eval_ns.append(elapsed)
            raw_rows.append({"profile": profile, "metric": "eval.batch", "run": i - WARMUP_RUNS + 1, "ns": elapsed})

        q_scalars = [adapter.encrypt(q, key) for q in QUANTITIES]
        started = time.perf_counter_ns()
        scalar_cts = eval_scalar_server(adapter, key, q_scalars)
        elapsed = time.perf_counter_ns() - started
        if i >= WARMUP_RUNS:
            scalar_eval_ns.append(elapsed)
            raw_rows.append({"profile": profile, "metric": "eval.scalar_eight", "run": i - WARMUP_RUNS + 1, "ns": elapsed})

        if i == WARMUP_RUNS:
            b_vals = adapter.decrypt(batch_ct, local)
            s_vals = [adapter.decrypt(c, local)[0] for c in scalar_cts]
            for b_v, s_v, ref in zip(b_vals, s_vals, refs):
                bound = bill_bound(float(ref))
                assert abs(b_v - float(ref)) <= bound, (b_v, ref)
                assert abs(s_v - float(ref)) <= bound, (s_v, ref)

    # 2. Real HTTP end-to-end against a separate server process.
    batch_e2e_ns: list[int] = []
    scalar_e2e_ns: list[int] = []
    batch_resp_bin: list[int] = []
    batch_resp_b64: list[int] = []
    scalar_resp_bin: list[int] = []
    scalar_resp_b64: list[int] = []
    batch_req_bin: list[int] = []
    batch_req_b64: list[int] = []
    scalar_req_bin: list[int] = []
    scalar_req_b64: list[int] = []
    max_batch_err = 0.0
    max_scalar_err = 0.0

    with server_process(workdir / f"batch-bench-{profile}.sqlite3") as api:
        client = StoreClient(api, workdir / f"keys-{profile}")
        batch_user = f"simd-batch-{profile}"
        scalar_user = f"simd-scalar-{profile}"
        client.activate(batch_user, profile)
        client.activate(scalar_user, profile)
        client.topup(scalar_user, 50_000_000)

        # Explicit per-slot verification for 2-order and 8-order batches (Table 2.8).
        slot_verification: dict[str, list[dict[str, Any]]] = {}
        for count in (2, 8):
            res = client.batch_transact(batch_user, ORDERS[:count], QUANTITIES[:count])
            rows_slot = []
            for idx, (order, qty, item, ref) in enumerate(zip(ORDERS[:count], QUANTITIES[:count], res["totals"], refs[:count])):
                err = errors(ref, item["value"])
                bound = bill_bound(float(ref))
                passed = err["abs_error"] <= bound
                assert passed, (profile, count, idx, err, bound)
                rows_slot.append({
                    "slot": idx,
                    "product_id": order["product_id"],
                    "quantity": qty,
                    "discount_id": order["discount_id"],
                    **err,
                    "bound": bound,
                    "pass": passed,
                })
            slot_verification[f"batch_{count}"] = rows_slot

        b_bundle, b_local = client._load_account(batch_user)
        s_bundle, s_local = client._load_account(scalar_user)
        b_key = b_bundle.artifacts.context
        s_key = s_bundle.artifacts.context

        def run_batch_http() -> tuple[str, str, list[float]]:
            q_enc = adapter.serialize(adapter.encrypt_vector(QUANTITIES, b_key))
            status, body = http(api + "/batch-transact", "POST", {
                "user_id": batch_user,
                "orders": ORDERS,
                "quantity_ciphertext": q_enc,
            })
            assert status == 200, body
            vals = adapter.decrypt(adapter.deserialize(body["total_ciphertext"], b_key, size=len(ORDERS)), b_local)
            return q_enc, body["total_ciphertext"], vals

        def run_scalar_http() -> tuple[list[str], list[str], list[float]]:
            q_encs: list[str] = []
            t_encs: list[str] = []
            vals: list[float] = []
            for order, qty in zip(ORDERS, QUANTITIES):
                q_enc = adapter.serialize(adapter.encrypt(qty, s_key))
                m_enc = adapter.serialize(adapter.encrypt_vector([order["product_id"], qty, order["discount_id"]], s_key))
                status, body = http(api + "/transact", "POST", {
                    "user_id": scalar_user,
                    "product_id": order["product_id"],
                    "discount_id": order["discount_id"],
                    "quantity_ciphertext": q_enc,
                    "metadata_ciphertext": m_enc,
                })
                assert status == 200, body
                t_val = adapter.decrypt(adapter.deserialize(body["total"], s_key), s_local)[0]
                q_encs.append(q_enc)
                t_encs.append(body["total"])
                vals.append(t_val)
            return q_encs, t_encs, vals

        for i in range(WARMUP_RUNS + MEASURED_RUNS):
            started = time.perf_counter_ns()
            b_req, b_resp, b_vals = run_batch_http()
            elapsed = time.perf_counter_ns() - started
            if i >= WARMUP_RUNS:
                batch_e2e_ns.append(elapsed)
                raw_rows.append({"profile": profile, "metric": "e2e.batch", "run": i - WARMUP_RUNS + 1, "ns": elapsed})
                batch_req_bin.append(len(base64.b64decode(b_req)))
                batch_req_b64.append(len(b_req))
                batch_resp_bin.append(len(base64.b64decode(b_resp)))
                batch_resp_b64.append(len(b_resp))

            started = time.perf_counter_ns()
            s_reqs, s_resps, s_vals = run_scalar_http()
            elapsed = time.perf_counter_ns() - started
            if i >= WARMUP_RUNS:
                scalar_e2e_ns.append(elapsed)
                raw_rows.append({"profile": profile, "metric": "e2e.scalar_eight", "run": i - WARMUP_RUNS + 1, "ns": elapsed})
                scalar_req_bin.append(sum(len(base64.b64decode(x)) for x in s_reqs))
                scalar_req_b64.append(sum(len(x) for x in s_reqs))
                scalar_resp_bin.append(sum(len(base64.b64decode(x)) for x in s_resps))
                scalar_resp_b64.append(sum(len(x) for x in s_resps))

            for b_v, s_v, ref in zip(b_vals, s_vals, refs):
                bound = bill_bound(float(ref))
                b_err = abs(b_v - float(ref))
                s_err = abs(s_v - float(ref))
                assert b_err <= bound and s_err <= bound, (b_v, s_v, ref, bound)
                max_batch_err = max(max_batch_err, b_err)
                max_scalar_err = max(max_scalar_err, s_err)

    eval_batch_s = summarize_ms(batch_eval_ns)
    eval_scalar_s = summarize_ms(scalar_eval_ns)
    e2e_batch_s = summarize_ms(batch_e2e_ns)
    e2e_scalar_s = summarize_ms(scalar_e2e_ns)

    result = {
        "profile": profile,
        "warmup_runs": WARMUP_RUNS,
        "measured_runs": MEASURED_RUNS,
        "environment": environment(),
        "orders": ORDERS,
        "quantities": QUANTITIES,
        "reference_totals": [str(r) for r in refs],
        "slot_verification": slot_verification,
        "max_abs_error": {"batch": max_batch_err, "scalar_eight": max_scalar_err},
        "evaluation_ms": {
            "batch": eval_batch_s,
            "scalar_eight": eval_scalar_s,
            "speedup_median": round(eval_scalar_s["median_ms"] / eval_batch_s["median_ms"], 2),
        },
        "end_to_end_ms": {
            "batch": e2e_batch_s,
            "scalar_eight": e2e_scalar_s,
            "speedup_median": round(e2e_scalar_s["median_ms"] / e2e_batch_s["median_ms"], 2),
        },
        "sizes": {
            "request_quantity_binary_bytes": {"batch": int(median(batch_req_bin)), "scalar_eight_sum": int(median(scalar_req_bin))},
            "request_quantity_base64_bytes": {"batch": int(median(batch_req_b64)), "scalar_eight_sum": int(median(scalar_req_b64))},
            "response_total_binary_bytes": {"batch": int(median(batch_resp_bin)), "scalar_eight_sum": int(median(scalar_resp_bin))},
            "response_total_base64_bytes": {"batch": int(median(batch_resp_b64)), "scalar_eight_sum": int(median(scalar_resp_b64))},
        },
    }
    print(
        f"[{profile}] eval batch={eval_batch_s['median_ms']:.2f}ms vs scalar8x={eval_scalar_s['median_ms']:.2f}ms "
        f"({result['evaluation_ms']['speedup_median']}x) | "
        f"e2e batch={e2e_batch_s['median_ms']:.2f}ms vs scalar8x={e2e_scalar_s['median_ms']:.2f}ms "
        f"({result['end_to_end_ms']['speedup_median']}x)",
        flush=True,
    )
    return result, raw_rows


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="if4020-batch-bench-") as directory:
        workdir = Path(directory)
        for profile in PROFILES:
            result, raw_rows = run_profile(profile, workdir)
            results[profile] = result
            write_csv(OUT / f"raw_timings_{profile}.csv", raw_rows)
    write_json(OUT / "summary.json", results)

    env = results["balanced"]["environment"]
    lines = [
        "# Hasil benchmark SIMD batching (8 tagihan)", "",
        f"Lingkungan: {env['cpu']} ({env['logical_cpus']} CPU logis, {env['memory_gib']} GiB), {env['os']}, "
        f"Python {env['python']}, TenSEAL {env['tenseal']}, 1 thread. "
        f"Pemanasan {WARMUP_RUNS}x, diukur {MEASURED_RUNS}x, `time.perf_counter_ns` (monotonik), P95 = nearest-rank.", "",
        "Evaluasi server diukur tanpa enkripsi klien, serialisasi, jaringan, dan basis data. "
        "End-to-end mencakup enkripsi klien, HTTP ke proses server terpisah (`POST /batch-transact` vs 8× `POST /transact`), dan dekripsi.", "",
        "| Profil | Evaluasi batch median / P95 (ms) | Evaluasi scalar 8× median / P95 (ms) | E2E HTTP batch median / P95 (ms) | E2E HTTP scalar 8× median / P95 (ms) | Ukuran total biner batch / scalar (B) | Ukuran total Base64 batch / scalar (B) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for profile, data in results.items():
        ev = data["evaluation_ms"]
        e2e = data["end_to_end_ms"]
        sz = data["sizes"]
        lines.append(
            f"| {profile} | {ev['batch']['median_ms']:.3f} / {ev['batch']['p95_ms']:.3f} | "
            f"{ev['scalar_eight']['median_ms']:.3f} / {ev['scalar_eight']['p95_ms']:.3f} | "
            f"{e2e['batch']['median_ms']:.3f} / {e2e['batch']['p95_ms']:.3f} | "
            f"{e2e['scalar_eight']['median_ms']:.3f} / {e2e['scalar_eight']['p95_ms']:.3f} | "
            f"{sz['response_total_binary_bytes']['batch']:,} / {sz['response_total_binary_bytes']['scalar_eight_sum']:,} | "
            f"{sz['response_total_base64_bytes']['batch']:,} / {sz['response_total_base64_bytes']['scalar_eight_sum']:,} |"
        )
    lines += [
        "", "## Verifikasi per slot (batch 2 dan 8 tagihan)", "",
        "| Profil | Batch | Slot | Produk | Kuantitas | Diskon | Acuan | Dekripsi mentah | Galat abs | Batas | Status |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for profile, data in results.items():
        for count in (2, 8):
            for row in data["slot_verification"][f"batch_{count}"]:
                lines.append(
                    f"| {profile} | {count} | {row['slot']} | {row['product_id']} | {row['quantity']} | {row['discount_id']} | "
                    f"{row['reference']} | {float(row['decrypted_raw']):.6f} | {row['abs_error']:.3e} | {row['bound']:.3e} | "
                    f"{'LULUS' if row['pass'] else 'GAGAL'} |"
                )
    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"generated -> {OUT}")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONHASHSEED", "0")
    main()
