"""M1 envelope wrapping microbenchmark.

Run from a clean Git worktree.  The clean-state check is captured before the
CSV and manifest files are written, so a successful run is recorded as
``dirty=false`` while its generated artifacts make the worktree dirty only
after the measurement has completed.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .kem import (
    AES_NONCE_BYTES,
    AES_TAG_BYTES,
    DEK_BYTES,
    adapter_for_suite,
    available_mlkem_backends,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
N = 1000
WARMUP = 50
PAYLOAD = b"Synthetic insurance payload for M1. " * 114
SUITES = (
    "rsa-2048-oaep",
    "rsa-3072-oaep",
    "ml-kem-768-native",
    "ml-kem-768-python",
    "hybrid-x25519-ml-kem-768",
)
OPS = ("keygen", "encaps", "decaps", "wrap", "unwrap", "rewrap")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git_snapshot() -> tuple[str, bool]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return commit, bool(status.strip())


def _percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _measure(operation: Callable[[], Any]) -> list[float]:
    for _ in range(WARMUP):
        operation()
    values: list[float] = []
    for _ in range(N):
        started = time.perf_counter_ns()
        operation()
        values.append((time.perf_counter_ns() - started) / 1000.0)
    return values


def _keygen_operation(adapter: Any) -> Callable[[], Any]:
    return adapter.generate_keypair


def _prepare(adapter: Any) -> dict[str, Any]:
    old = adapter.generate_keypair()
    new = adapter.generate_keypair()
    dek = os.urandom(DEK_BYTES)
    wrapped = adapter.wrap(old.public, dek)
    shared_secret, kem_ciphertext = adapter.encapsulate(old.public)
    return {
        "old": old,
        "new": new,
        "dek": dek,
        "wrapped": wrapped,
        "kem_ciphertext": kem_ciphertext,
        "shared_secret": shared_secret,
    }


def _operations(adapter: Any, prepared: dict[str, Any]) -> dict[str, Callable[[], Any]]:
    old = prepared["old"]
    new = prepared["new"]
    dek = prepared["dek"]
    wrapped = prepared["wrapped"]
    kem_ciphertext = prepared["kem_ciphertext"]
    return {
        "keygen": _keygen_operation(adapter),
        "encaps": lambda: adapter.encapsulate(old.public),
        "decaps": lambda: adapter.decapsulate(old.private, kem_ciphertext),
        "wrap": lambda: adapter.wrap(old.public, dek),
        "unwrap": lambda: adapter.unwrap(old.private, wrapped),
        "rewrap": lambda: adapter.rewrap(old.private, new.public, wrapped),
    }


def _stats(values: list[float]) -> dict[str, float]:
    return {
        "mean_us": statistics.fmean(values),
        "stddev_us": statistics.stdev(values),
        "p50_us": _percentile(values, 0.50),
        "p95_us": _percentile(values, 0.95),
        "min_us": min(values),
        "max_us": max(values),
    }


def _size_row(adapter: Any, keypair: Any) -> dict[str, Any]:
    wrapped = adapter.wrap(keypair.public, os.urandom(DEK_BYTES))
    encapsulation_bytes = adapter.encapsulation_bytes()
    wrapped_dek_bytes = len(wrapped)
    payload_ciphertext_bytes = len(PAYLOAD) + AES_NONCE_BYTES + AES_TAG_BYTES
    return {
        "suite": adapter.name,
        "backend": getattr(adapter, "backend", "native"),
        "key_storage_format": adapter.key_storage_format,
        "payload_plaintext_bytes": len(PAYLOAD),
        "public_key_bytes": adapter.public_key_bytes(keypair.public),
        "private_key_bytes": adapter.private_key_bytes(keypair.private),
        "kem_ciphertext_bytes": encapsulation_bytes,
        "wrap_nonce_bytes": 0 if adapter.name.startswith("rsa-") else AES_NONCE_BYTES,
        "wrapped_dek_bytes": wrapped_dek_bytes,
        "payload_ciphertext_bytes": payload_ciphertext_bytes,
        "total_envelope_bytes": payload_ciphertext_bytes + wrapped_dek_bytes,
    }


def _append_manifest(path: Path, entry: dict[str, Any]) -> None:
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(existing, list):
            raise ValueError("run_manifest.json must contain an array")
    else:
        existing = []
    existing.append(entry)
    path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def run_benchmark(
    out: Path = ARTIFACTS, *, n: int = N, warmup: int = WARMUP
) -> dict[str, Any]:
    """Measure all five M1 suites and write the two source CSVs."""

    if n != N or warmup != WARMUP:
        raise ValueError("M1 completion artifacts must use N=1000 and warmup=50")
    out = out.resolve()
    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("M1 measurements require a clean Git worktree")
    started_at = _utc_now()
    native_available = "native" in available_mlkem_backends()
    if not native_available:
        suites = tuple(suite for suite in SUITES if suite != "ml-kem-768-native")
    else:
        suites = SUITES
    latency_rows: list[dict[str, Any]] = []
    size_rows: list[dict[str, Any]] = []
    for suite in suites:
        adapter = adapter_for_suite(suite, native_mlkem=native_available)
        prepared = _prepare(adapter)
        size_rows.append(_size_row(adapter, prepared["old"]))
        for operation, callback in _operations(adapter, prepared).items():
            values = _measure(callback)
            latency_rows.append(
                {
                    "suite": adapter.name,
                    "backend": getattr(adapter, "backend", "native"),
                    "operation": operation,
                    "n": n,
                    "warmup": warmup,
                    **_stats(values),
                }
            )
    out.mkdir(parents=True, exist_ok=True)
    latency_fields = [
        "suite",
        "backend",
        "operation",
        "n",
        "warmup",
        "mean_us",
        "stddev_us",
        "p50_us",
        "p95_us",
        "min_us",
        "max_us",
    ]
    size_fields = [
        "suite",
        "backend",
        "key_storage_format",
        "payload_plaintext_bytes",
        "public_key_bytes",
        "private_key_bytes",
        "kem_ciphertext_bytes",
        "wrap_nonce_bytes",
        "wrapped_dek_bytes",
        "payload_ciphertext_bytes",
        "total_envelope_bytes",
    ]
    microbench_path = out / "microbench.csv"
    size_path = out / "size_table.csv"
    _write_csv(microbench_path, latency_fields, latency_rows)
    _write_csv(size_path, size_fields, size_rows)
    finished_at = _utc_now()
    manifest = {
        "run_id": f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-M1-microbench-n{n}-warmup{warmup}",
        "git_commit": commit,
        "dirty": dirty,
        "python": platform.python_version(),
        "cryptography": importlib.metadata.version("cryptography"),
        "kyber_py": importlib.metadata.version("kyber-py"),
        "backend": "native" if native_available else "python",
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n": n,
            "warmup": warmup,
            "suites": list(suites),
            "payload_plaintext_bytes": len(PAYLOAD),
            "aad": "synthetic-policy-id",
        },
        "started_at": started_at,
        "finished_at": finished_at,
        "artifacts": {
            "microbench": str(microbench_path.relative_to(REPO_ROOT)).replace(
                "\\", "/"
            ),
            "sizes": str(size_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "microbench_sha256": hashlib.sha256(
                microbench_path.read_bytes()
            ).hexdigest(),
            "sizes_sha256": hashlib.sha256(size_path.read_bytes()).hexdigest(),
        },
    }
    _append_manifest(out / "run_manifest.json", manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the M1 microbenchmark")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    manifest = run_benchmark(args.out)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
