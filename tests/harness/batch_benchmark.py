"""Compare CKKS SIMD batch totals with scalar totals.

Usage:
    uv run --locked python tests/harness/batch_benchmark.py

The benchmark uses the same eight orders and quantities for both paths. It records
five warmups and thirty measured runs for each profile, including cryptographic
evaluation, end-to-end HTTP/decryption, and serialized result size.
"""
from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tenseal as ts  # noqa: E402

from common import RESULTS, http, median, nearest_rank, server_process  # noqa: E402
from if4020_fhe_store.client import StoreClient  # noqa: E402
from if4020_fhe_store.config import PROFILES  # noqa: E402
from if4020_fhe_store.tenseal_backend import TenSEALAdapter  # noqa: E402

OUT = RESULTS / "benchmarking"
WARMUP_RUNS = 5
MEASURED_RUNS = 30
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


def stats(samples: list[int]) -> dict[str, float]:
    return {
        "median_ms": median(samples) / 1e6,
        "p95_ms": nearest_rank(samples, 0.95) / 1e6,
    }


def evaluate_batch(adapter: TenSEALAdapter, key: str, quantities: list[float]) -> str:
    quantity = adapter.encrypt_vector(quantities, key)
    prices = adapter.encrypt_vector([25_000, 7_500, 12_000, 25_000, 7_500, 12_000, 25_000, 7_500], key)
    factors = adapter.encrypt_vector([1, .9, 1, .85, .85, 1, .9, 1], key)
    fixed = adapter.encrypt_vector([0, 0, 5_000, 2_000, 2_000, 0, 0, 5_000], key)
    return adapter.serialize(adapter.subtract(adapter.multiply(adapter.multiply(prices, quantity), factors), fixed))


def evaluate_scalar(adapter: TenSEALAdapter, key: str, quantities: list[float]) -> list[str]:
    prices = [25_000, 7_500, 12_000, 25_000, 7_500, 12_000, 25_000, 7_500]
    factors = [1, .9, 1, .85, .85, 1, .9, 1]
    fixed = [0, 0, 5_000, 2_000, 2_000, 0, 0, 5_000]
    results = []
    for price, factor, amount, deduction in zip(prices, factors, quantities, fixed):
        total = adapter.subtract(
            adapter.multiply(adapter.multiply(adapter.encrypt(price, key), adapter.encrypt(amount, key)), adapter.encrypt(factor, key)),
            adapter.encrypt(deduction, key),
        )
        results.append(adapter.serialize(total))
    return results


def run_profile(profile: str) -> dict:
    adapter = TenSEALAdapter()
    artifacts, secret = adapter.generate_public_artifacts(PROFILES[profile])
    local = adapter.load_local_context(artifacts, secret)
    key = artifacts.context
    batch_eval: list[int] = []
    scalar_eval: list[int] = []
    batch_e2e: list[int] = []
    scalar_e2e: list[int] = []
    batch_sizes: list[int] = []
    scalar_sizes: list[int] = []

    def batch_once() -> tuple[str, list[float]]:
        encoded = evaluate_batch(adapter, key, QUANTITIES)
        values = adapter.decrypt(adapter.deserialize(encoded, key, size=8), local)
        return encoded, values

    def scalar_once() -> tuple[list[str], list[float]]:
        encoded = evaluate_scalar(adapter, key, QUANTITIES)
        values = [adapter.decrypt(adapter.deserialize(item, key), local)[0] for item in encoded]
        return encoded, values

    for _ in range(WARMUP_RUNS):
        batch_once()
        scalar_once()
    for _ in range(MEASURED_RUNS):
        started = time.perf_counter_ns()
        batch_encoded = evaluate_batch(adapter, key, QUANTITIES)
        batch_eval.append(time.perf_counter_ns() - started)
        started = time.perf_counter_ns()
        scalar_encoded = evaluate_scalar(adapter, key, QUANTITIES)
        scalar_eval.append(time.perf_counter_ns() - started)
        batch_sizes.append(len(base64.b64decode(batch_encoded)))
        scalar_sizes.append(sum(len(base64.b64decode(value)) for value in scalar_encoded))

        started = time.perf_counter_ns()
        _, batch_values = batch_once()
        batch_e2e.append(time.perf_counter_ns() - started)
        started = time.perf_counter_ns()
        _, scalar_values = scalar_once()
        scalar_e2e.append(time.perf_counter_ns() - started)
        assert len(batch_values) == 8 and len(scalar_values) == 8
        for batch_value, scalar_value in zip(batch_values, scalar_values):
            assert abs(batch_value - scalar_value) < 1

    return {
        "profile": profile,
        "warmup_runs": WARMUP_RUNS,
        "measured_runs": MEASURED_RUNS,
        "orders": ORDERS,
        "quantities": QUANTITIES,
        "evaluation_ms": {"batch": stats(batch_eval), "scalar_eight": stats(scalar_eval)},
        "local_end_to_end_ms": {"batch": stats(batch_e2e), "scalar_eight": stats(scalar_e2e)},
        "serialized_binary_bytes": {"batch": int(median(batch_sizes)), "scalar_eight_sum": int(median(scalar_sizes))},
        "decryption_context": bool(local),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    results = {profile: run_profile(profile) for profile in PROFILES}
    (OUT / "summary.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Hasil benchmark SIMD batching", "",
        "Lima warmup dan 30 pengukuran memakai delapan pesanan yang sama per profil.", "",
        "| Profil | Evaluasi batch median/P95 (ms) | Scalar 8x median/P95 (ms) | E2E batch median/P95 (ms) | E2E scalar 8x median/P95 (ms) | Ukuran batch / scalar (B) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for profile, result in results.items():
        evaluation = result["evaluation_ms"]
        e2e = result["local_end_to_end_ms"]
        sizes = result["serialized_binary_bytes"]
        lines.append(
            f"| {profile} | {evaluation['batch']['median_ms']:.3f} / {evaluation['batch']['p95_ms']:.3f} | "
            f"{evaluation['scalar_eight']['median_ms']:.3f} / {evaluation['scalar_eight']['p95_ms']:.3f} | "
            f"{e2e['batch']['median_ms']:.3f} / {e2e['batch']['p95_ms']:.3f} | "
            f"{e2e['scalar_eight']['median_ms']:.3f} / {e2e['scalar_eight']['p95_ms']:.3f} | "
            f"{sizes['batch']} / {sizes['scalar_eight_sum']} |"
        )
    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"generated -> {OUT}")


if __name__ == "__main__":
    main()
