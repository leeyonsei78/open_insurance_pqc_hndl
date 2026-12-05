"""Local synthetic-envelope storage calibration for M2 IO assumptions."""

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
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
SIZE_TABLE = ARTIFACTS / "size_table.csv"
N = 1000
WARMUP = 50
SUITE = "ml-kem-768-native"
BACKEND = "native"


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


def _load_size_source() -> tuple[dict[str, int], str]:
    rows = list(csv.DictReader(SIZE_TABLE.open(encoding="utf-8", newline="")))
    row = next(
        (
            item
            for item in rows
            if item["suite"] == SUITE and item["backend"] == BACKEND
        ),
        None,
    )
    if row is None:
        raise ValueError("native ML-KEM size row is missing")
    sizes = {
        "payload_ciphertext_bytes": int(row["payload_ciphertext_bytes"]),
        "wrapped_dek_bytes": int(row["wrapped_dek_bytes"]),
    }
    return sizes, hashlib.sha256(SIZE_TABLE.read_bytes()).hexdigest()


def _stats(values: list[float], logical_bytes: int) -> dict[str, float]:
    ordered = sorted(values)

    def percentile(probability: float) -> float:
        position = (len(ordered) - 1) * probability
        lower = int(position)
        upper = min(lower + 1, len(ordered) - 1)
        fraction = position - lower
        return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction

    p50 = percentile(0.50)
    p95 = percentile(0.95)
    return {
        "mean_us": statistics.fmean(values),
        "stddev_us": statistics.stdev(values),
        "p50_us": p50,
        "p95_us": p95,
        "min_us": min(values),
        "max_us": max(values),
        "logical_throughput_mib_s_p50": logical_bytes * 1_000_000.0 / (p50 * 1024.0**2),
        "logical_throughput_mib_s_mean": logical_bytes
        * 1_000_000.0
        / (statistics.fmean(values) * 1024.0**2),
    }


def _measure(operation: Callable[[], int]) -> list[float]:
    for _ in range(WARMUP):
        operation()
    values: list[float] = []
    for _ in range(N):
        started = time.perf_counter_ns()
        operation()
        values.append((time.perf_counter_ns() - started) / 1000.0)
    return values


def _in_place_dek_rewrite(
    path: Path, payload_ciphertext_bytes: int, wrapped_dek: bytes
) -> int:
    with path.open("r+b") as handle:
        handle.seek(payload_ciphertext_bytes)
        written = handle.write(wrapped_dek)
        handle.flush()
        os.fsync(handle.fileno())
    return written


def _atomic_payload_rotation(path: Path, envelope: bytes) -> int:
    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix="rotation-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = handle.name
            written = handle.write(envelope)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
        return written
    finally:
        if temporary_path is not None:
            Path(temporary_path).unlink(missing_ok=True)


def run_calibration(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Measure synthetic local-file DEK-only and payload-rotation writes."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("storage calibration requires a clean Git worktree")
    sizes, size_sha256 = _load_size_source()
    payload = os.urandom(sizes["payload_ciphertext_bytes"])
    wrapped_dek = os.urandom(sizes["wrapped_dek_bytes"])
    envelope = payload + wrapped_dek
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        "-M1-storage-calibration"
    )
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="insurance-storage-") as directory:
        path = Path(directory) / "envelope.bin"
        path.write_bytes(envelope)
        operations = (
            (
                "dek_only_in_place",
                sizes["wrapped_dek_bytes"],
                sizes["wrapped_dek_bytes"],
                False,
                lambda: _in_place_dek_rewrite(
                    path, sizes["payload_ciphertext_bytes"], wrapped_dek
                ),
            ),
            (
                "payload_rotation_atomic_replace",
                len(envelope),
                len(envelope),
                True,
                lambda: _atomic_payload_rotation(path, envelope),
            ),
        )
        for (
            operation,
            logical_bytes,
            file_bytes,
            payload_rewritten,
            callback,
        ) in operations:
            values = _measure(callback)
            rows.append(
                {
                    "measurement_type": "local_storage_calibration",
                    "suite": SUITE,
                    "backend": BACKEND,
                    "operation": operation,
                    "n": N,
                    "warmup": WARMUP,
                    "payload_ciphertext_bytes": sizes["payload_ciphertext_bytes"],
                    "wrapped_dek_bytes": sizes["wrapped_dek_bytes"],
                    "logical_rewrite_bytes": logical_bytes,
                    "file_write_bytes": file_bytes,
                    "payload_rewritten": payload_rewritten,
                    "fsync": True,
                    "storage_scope": "local tempfile filesystem",
                    **_stats(values, logical_bytes),
                }
            )

    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / "m1_storage_calibration.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    finished_at = _utc_now()
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "local_synthetic_envelope_storage_calibration",
        "started_at": started_at,
        "finished_at": finished_at,
        "python": platform.python_version(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n": N,
            "warmup": WARMUP,
            "suite": SUITE,
            "backend": BACKEND,
            "source_size_table": "paper/artifacts/size_table.csv",
            "source_size_table_sha256": size_sha256,
            "storage_scope": "local tempfile filesystem",
            "fsync": True,
            "payload_fixture": "synthetic random ciphertext bytes; not retained",
        },
        "artifacts": {
            "calibration": str(csv_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    }
    json_path = out / "m1_storage_calibration.json"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_path = out / "run_manifest.json"
    existing = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing.append(
        {
            "run_id": run_id,
            "git_commit": commit,
            "dirty": dirty,
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
            "kyber_py": importlib.metadata.version("kyber-py"),
            "backend": BACKEND,
            "host": summary["host"],
            "params": summary["params"],
            "started_at": started_at,
            "finished_at": finished_at,
            "artifacts": summary["artifacts"]
            | {
                "summary_json": str(json_path.relative_to(REPO_ROOT)).replace("\\", "/")
            },
        }
    )
    manifest_path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Measure local synthetic-envelope storage operations"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_calibration(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
