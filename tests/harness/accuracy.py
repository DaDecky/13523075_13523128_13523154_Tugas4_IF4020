"""Numerical accuracy over five transaction sequences per CKKS profile.

Usage (from the repository root):
    uv run --locked python tests/harness/accuracy.py

Every sequence runs through the real client (StoreClient) and a separate store
server process. After every topup and purchase the decrypted balance (and bill)
is compared with an exact Decimal reference, before any rounding for display.

Output in tests/results/accuracy/:
    steps_<profile>.csv   one row per operation (raw decrypted value, abs/rel error, bound)
    summary.json          per-sequence maximum errors and pass/fail
    summary.md            tables for the report
"""
from __future__ import annotations

import sys
import tempfile
from decimal import Decimal
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (  # noqa: E402
    RELATIVE_TOLERANCE, RESULTS, ZERO_TOLERANCE, environment, errors, http, server_process, write_csv, write_json,
)
from if4020_fhe_store.client import StoreClient  # noqa: E402
from if4020_fhe_store.config import PROFILES  # noqa: E402

OUT = RESULTS / "accuracy"

# ("topup", amount) or ("buy", product_id, quantity, discount_id). Identical for both profiles.
SEQUENCES: dict[str, list[tuple]] = {
    "S1 campuran dasar": [
        ("topup", "100000"), ("buy", 1, 1, 0), ("buy", 2, 3, 1), ("topup", "2500.50"),
        ("buy", 3, 2, 2), ("buy", 1, 1.5, 3), ("topup", "50000"), ("buy", 2, 10, 0),
    ],
    "S2 nominal desimal": [
        ("topup", "12345.67"), ("buy", 2, 0.5, 0), ("topup", "0.33"), ("buy", 3, 1.25, 1),
        ("topup", "999.99"), ("buy", 2, 2.75, 3), ("topup", "4321.09"), ("buy", 1, 0.2, 1),
        ("topup", "0.01"), ("buy", 3, 0.1, 0),
    ],
    "S3 rantai panjang": [("topup", "1000000")] + [
        ("buy", 1 + i % 3, 1 + i % 4, i % 4) for i in range(14)
    ] + [("topup", "250000")],
    "S4 nominal besar": [
        ("topup", "5000000"), ("buy", 1, 40, 1), ("buy", 3, 100, 3), ("topup", "7500000.75"),
        ("buy", 2, 250, 2), ("buy", 1, 120, 0),
    ],
    "S5 saldo negatif": [
        ("topup", "20000"), ("buy", 1, 1, 3), ("buy", 1, 1, 0), ("topup", "5000"),
        ("buy", 3, 2, 1), ("topup", "60000"), ("buy", 2, 1, 2),
    ],
}


def bill(catalog: dict, product: int, quantity: float, discount: int) -> Decimal:
    price = Decimal(str(catalog["products"][str(product)]["price"]))
    rule = catalog["discounts"][str(discount)]
    return price * Decimal(str(quantity)) * (1 - Decimal(str(rule["rate"]))) - Decimal(str(rule["fixed"]))


def run_sequence(client: StoreClient, catalog: dict, profile: str, name: str, steps: list[tuple], index: int) -> list[dict[str, Any]]:
    user = f"acc-{profile}-{index}"
    client.activate(user, profile)
    balance_ref, bound = Decimal(0), ZERO_TOLERANCE
    rows = []
    for number, step in enumerate(steps, 1):
        row: dict[str, Any] = {"profile": profile, "sequence": name, "step": number, "operation": step[0]}
        if step[0] == "topup":
            amount = Decimal(step[1])
            balance = client.topup(user, float(amount))["value"]
            balance_ref += amount
            bound += RELATIVE_TOLERANCE * float(abs(amount))
            row.update({"input": step[1]})
            bill_ok = True
        else:
            _, product, quantity, discount = step
            total_ref = bill(catalog, product, quantity, discount)
            result = client.transact(user, product, quantity, discount)
            balance = result["balance"]["value"]
            balance_ref -= total_ref
            bound += RELATIVE_TOLERANCE * float(abs(total_ref))
            bill_err = errors(total_ref, result["total"]["value"])
            bill_bound = ZERO_TOLERANCE + RELATIVE_TOLERANCE * float(abs(total_ref))
            bill_ok = bill_err["abs_error"] <= bill_bound
            row.update({"input": f"produk {product} x {quantity}, diskon {discount}",
                        "bill_reference": bill_err["reference"], "bill_decrypted_raw": bill_err["decrypted_raw"],
                        "bill_abs_error": bill_err["abs_error"], "bill_rel_error": bill_err["rel_error"],
                        "bill_bound": bill_bound})
        err = errors(balance_ref, balance)
        row.update({"balance_reference": err["reference"], "balance_decrypted_raw": err["decrypted_raw"],
                    "balance_abs_error": err["abs_error"],
                    "balance_rel_error": "tidak terdefinisi" if err["rel_error"] is None else err["rel_error"],
                    "balance_bound": bound,
                    "rounded_2dp_matches_reference": f"{balance:.2f}" == f"{balance_ref:.2f}",
                    "pass": err["abs_error"] <= bound and bill_ok})
        rows.append(row)
    return rows


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {"environment": environment(),
                               "tolerance": {"zero": ZERO_TOLERANCE, "relative_per_operation": RELATIVE_TOLERANCE},
                               "sequences": {name: len(steps) for name, steps in SEQUENCES.items()}, "results": []}
    all_ok = True
    with tempfile.TemporaryDirectory(prefix="if4020-accuracy-") as directory:
        with server_process(Path(directory) / "accuracy.sqlite3") as api:
            catalog = http(api + "/catalog")[1]
            for profile in PROFILES:
                client = StoreClient(api, Path(directory) / f"keys-{profile}")
                profile_rows = []
                for index, (name, steps) in enumerate(SEQUENCES.items(), 1):
                    rows = run_sequence(client, catalog, profile, name, steps, index)
                    profile_rows += rows
                    rel = [r["balance_rel_error"] for r in rows if isinstance(r["balance_rel_error"], float)]
                    bills = [r["bill_abs_error"] for r in rows if "bill_abs_error" in r]
                    entry = {
                        "profile": profile, "sequence": name, "operations": len(rows),
                        "topups": sum(r["operation"] == "topup" for r in rows),
                        "purchases_no_discount": sum(1 for s in steps if s[0] == "buy" and s[3] == 0),
                        "purchases_with_discount": sum(1 for s in steps if s[0] == "buy" and s[3] != 0),
                        "max_balance_abs_error": max(r["balance_abs_error"] for r in rows),
                        "max_balance_rel_error": max(rel) if rel else None,
                        "max_bill_abs_error": max(bills) if bills else None,
                        "final_balance_reference": rows[-1]["balance_reference"],
                        "final_balance_decrypted_raw": rows[-1]["balance_decrypted_raw"],
                        "steps_rounding_to_2dp_differs": sum(not r["rounded_2dp_matches_reference"] for r in rows),
                        "pass": all(r["pass"] for r in rows),
                    }
                    all_ok &= entry["pass"]
                    summary["results"].append(entry)
                    print(f"{profile:9} {name:20} ops={entry['operations']:2} max|err|={entry['max_balance_abs_error']:.3e} "
                          f"{'LULUS' if entry['pass'] else 'GAGAL'}", flush=True)
                write_csv(OUT / f"steps_{profile}.csv", profile_rows)
    write_json(OUT / "summary.json", summary)
    lines = ["# Akurasi lima rangkaian transaksi", "",
             f"Batas galat saldo: {ZERO_TOLERANCE} + {RELATIVE_TOLERANCE} × Σ|nominal topup dan tagihan| sampai langkah itu. "
             "Galat relatif tidak terdefinisi saat acuan = 0.", "",
             "| Profil | Rangkaian | Operasi (topup / beli tanpa diskon / beli diskon) | Maks. galat saldo abs | Maks. galat saldo rel | "
             "Maks. galat tagihan abs | Langkah yang beda saat dibulatkan 2 desimal | Status |",
             "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for r in summary["results"]:
        rel = f"{r['max_balance_rel_error']:.2e}" if r["max_balance_rel_error"] is not None else "—"
        bill_err = f"{r['max_bill_abs_error']:.3e}" if r["max_bill_abs_error"] is not None else "—"
        lines.append(f"| {r['profile']} | {r['sequence']} | {r['operations']} ({r['topups']} / {r['purchases_no_discount']} / "
                     f"{r['purchases_with_discount']}) | {r['max_balance_abs_error']:.3e} | {rel} | {bill_err} | "
                     f"{r['steps_rounding_to_2dp_differs']} | {'LULUS' if r['pass'] else 'GAGAL'} |")
    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
