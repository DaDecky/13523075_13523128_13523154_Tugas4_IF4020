"""Shared helpers for the IF4020 Tugas 4 test harness.

Everything here runs on the client side or in a trusted test environment.
Reference values and decrypted results are written only to local result files
and are never sent to the store server.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "tests" / "results"

# ---------------------------------------------------------------------------
# Error tolerance, fixed before any test is run (see README "Pengujian").
#
# CKKS error grows with the magnitude of the operands: a multiplication adds
# roughly |x| * e_y + |y| * e_x. A flat tolerance in rupiah would therefore be
# either too loose for small amounts or fail for large ones. The harness uses a
# bound that grows with every operation applied to a value:
#   - a fresh ciphertext may differ by at most ZERO_TOLERANCE,
#   - every topup or purchase adds RELATIVE_TOLERANCE * |amount| to the bound.
# For one bill t the bound is ZERO_TOLERANCE + RELATIVE_TOLERANCE * |t|.
# ---------------------------------------------------------------------------
ZERO_TOLERANCE = 1e-3          # rupiah, for Enc(0) and fresh values
RELATIVE_TOLERANCE = 1e-5      # per processed rupiah
QUANTITY_TOLERANCE = 1e-3      # decrypted quantity in metadata
ID_TOLERANCE = 0.01            # same rule as the client when recovering IDs

WARMUP_RUNS = 5
MEASURED_RUNS = 30


def bill_bound(total: float) -> float:
    return ZERO_TOLERANCE + RELATIVE_TOLERANCE * abs(total)


def nearest_rank(values: list[float], percentile: float) -> float:
    """Nearest-rank percentile: element at position ceil(p * n), 1-based."""
    if not values:
        raise ValueError("no samples")
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile * len(ordered)))
    return ordered[rank - 1]


def median(values: list[float]) -> float:
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    return ordered[mid] if n % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def summarize_ms(samples_ns: list[int]) -> dict[str, float | int]:
    ms = [value / 1e6 for value in samples_ns]
    return {
        "n": len(ms),
        "median_ms": median(ms),
        "p95_ms": nearest_rank(ms, 0.95),
        "min_ms": min(ms),
        "max_ms": max(ms),
        "mean_ms": sum(ms) / len(ms),
    }


def errors(reference: Decimal | float, actual: float) -> dict[str, Any]:
    ref = Decimal(str(reference))
    diff = Decimal(repr(actual)) - ref
    absolute = abs(float(diff))
    relative = None if ref == 0 else absolute / abs(float(ref))
    return {
        "reference": str(ref),
        "decrypted_raw": repr(actual),
        "abs_error": absolute,
        "rel_error": relative,  # None means undefined (reference is zero)
    }


def b64_size(raw_len: int) -> int:
    return 4 * math.ceil(raw_len / 3)


def sha256(text: str | bytes) -> str:
    data = text.encode() if isinstance(text, str) else text
    return hashlib.sha256(data).hexdigest()


def short(value: Any, keep: int = 48) -> Any:
    """Shorten long Base64 strings for readable JSON examples."""
    if isinstance(value, str) and len(value) > 2 * keep:
        return f"{value[:keep]}…<{len(value)} karakter Base64>"
    if isinstance(value, dict):
        return {key: short(item, keep) for key, item in value.items()}
    if isinstance(value, list):
        return [short(item, keep) for item in value]
    return value


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields: list[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _memory_bytes() -> int | None:
    try:
        if sys.platform == "win32":
            import ctypes

            class Status(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = Status()
            status.dwLength = ctypes.sizeof(Status)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
            return int(status.ullTotalPhys)
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, OSError, ValueError):
        return None


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def environment() -> dict[str, Any]:
    memory = _memory_bytes()
    return {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "os": platform.platform(),
        "cpu": _cpu_model(),
        "logical_cpus": os.cpu_count(),
        "memory_gib": round(memory / 2**30, 2) if memory else None,
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "tenseal": importlib.metadata.version("tenseal"),
        "numpy": importlib.metadata.version("numpy"),
        "timer": "time.perf_counter_ns (monotonic)",
        "percentile_method": "nearest-rank, P95 = sorted[ceil(0.95 n) - 1]",
        "tenseal_threads": 1,
    }


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def server_process(database: Path, port: int | None = None) -> Iterator[str]:
    """Run the store API as a separate OS process, like the real deployment."""
    port = port or free_port()
    command = [
        sys.executable, "-c",
        "import sys; from if4020_fhe_store import main; sys.argv[0] = 'if4020-fhe-store'; main()",
        "--port", str(port), "--database", str(database),
    ]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                with urlopen(url + "/catalog", timeout=1):
                    break
            except (URLError, ConnectionError, TimeoutError):
                if process.poll() is not None:
                    raise RuntimeError("store server exited: " + process.stderr.read().decode(errors="replace"))
                if time.monotonic() > deadline:
                    raise RuntimeError("store server did not start")
                time.sleep(0.1)
        yield url
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        if process.stderr:
            process.stderr.close()


def http(url: str, method: str = "GET", payload: Any = None, raw: bytes | None = None) -> tuple[int, Any]:
    """Raw HTTP call that returns (status, parsed JSON or text) without raising."""
    data = raw if raw is not None else (None if payload is None else json.dumps(payload).encode())
    request = Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=30) as response:
            body = response.read()
            status = response.status
    except HTTPError as exc:
        body = exc.read()
        status = exc.code
        exc.close()
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body.decode(errors="replace")


class RecordingClient:
    """Wraps StoreClient._request to keep the JSON exchanged with the server."""

    def __init__(self, client: Any) -> None:
        self.client = client
        self.log: list[dict[str, Any]] = []
        original = client._request

        def recorded(path: str, payload: dict | None = None) -> dict:
            response = original(path, payload)
            self.log.append({"path": path, "request": payload, "response": response})
            return response

        client._request = recorded


def strip_fingerprint(encoded: str) -> bytes:
    """Remove the 32-byte context fingerprint the app prepends to ciphertexts."""
    return base64.b64decode(encoded)[32:]
