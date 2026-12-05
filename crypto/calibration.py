"""Independent native ML-KEM rewrap calibration for the M2 scheduler."""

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
from typing import Any

from .kem import DEK_BYTES, MLKEMAdapter

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
N = 1000
WARMUP = 50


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


def _percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _m1_operation_p50(path: Path, operation: str) -> float:
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if (
                row["suite"] == "ml-kem-768-native"
                and row["backend"] == "native"
                and row["operation"] == operation
            ):
                return float(row["p50_us"])
    raise ValueError(f"native M1 {operation} row is missing")


def _write_csv(path: Path, row: dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(row), lineterminator="\n")
        writer.writeheader()
        writer.writerow(row)


def _append_manifest(path: Path, entry: dict[str, Any]) -> None:
    existing = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    if not isinstance(existing, list):
        raise ValueError("run_manifest.json must contain an array")
    existing.append(entry)
    path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def run_calibration(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Measure actual native rewrap calls and compare them with M1 inputs."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("calibration measurements require a clean Git worktree")
    out = out.resolve()
    m1_path = out / "microbench.csv"
    adapter = MLKEMAdapter("native")
    old = adapter.generate_keypair()
    new = adapter.generate_keypair()
    dek = os.urandom(DEK_BYTES)
    wrapped = adapter.wrap(old.public, dek)
    for _ in range(WARMUP):
        adapter.rewrap(old.private, new.public, wrapped)
    values: list[float] = []
    started_at = _utc_now()
    for _ in range(N):
        started = time.perf_counter_ns()
        adapter.rewrap(old.private, new.public, wrapped)
        values.append((time.perf_counter_ns() - started) / 1000.0)
    m1_p50 = _m1_operation_p50(m1_path, "rewrap")
    m1_wrap_p50 = _m1_operation_p50(m1_path, "wrap")
    m1_unwrap_p50 = _m1_operation_p50(m1_path, "unwrap")
    row = {
        "measurement_type": "actual_crypto_calibration",
        "suite": "ml-kem-768-native",
        "backend": "native",
        "n": N,
        "warmup": WARMUP,
        "mean_us": statistics.fmean(values),
        "stddev_us": statistics.stdev(values),
        "p50_us": _percentile(values, 0.50),
        "p95_us": _percentile(values, 0.95),
        "m1_rewrap_p50_us": m1_p50,
        "scheduler_service_us": m1_wrap_p50 + m1_unwrap_p50,
        "ratio_to_m1_rewrap_p50": _percentile(values, 0.50) / m1_p50,
    }
    path = out / "m2_rewrap_calibration.csv"
    _write_csv(path, row)
    summary = {
        "run_id": f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-M2-calibration",
        "git_commit": commit,
        "dirty": dirty,
        "started_at": started_at,
        "finished_at": _utc_now(),
        "measurement_type": "actual_crypto_calibration",
        "python": platform.python_version(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {"n": N, "warmup": WARMUP},
        "m1_source": {
            "path": "paper/artifacts/microbench.csv",
            "sha256": hashlib.sha256(m1_path.read_bytes()).hexdigest(),
        },
        "result": row,
        "artifact": "paper/artifacts/m2_rewrap_calibration.csv",
    }
    json_path = out / "m2_rewrap_calibration.json"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    _append_manifest(
        out / "run_manifest.json",
        {
            "run_id": summary["run_id"],
            "git_commit": commit,
            "dirty": dirty,
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
            "kyber_py": importlib.metadata.version("kyber-py"),
            "backend": "native",
            "host": summary["host"],
            "params": summary["params"],
            "started_at": started_at,
            "finished_at": summary["finished_at"],
            "artifacts": {
                "csv": "paper/artifacts/m2_rewrap_calibration.csv",
                "json": "paper/artifacts/m2_rewrap_calibration.json",
            },
        },
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Calibrate native ML-KEM rewrap")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_calibration(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
