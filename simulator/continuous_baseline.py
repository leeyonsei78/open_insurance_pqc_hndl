"""Robustness comparison for continuous retention-priority scheduling."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import statistics
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ledger import generate_ledger
from .metrics import summarize
from .policy import select_continuous
from .scheduler import load_m1_timing, simulate, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
SEEDS = tuple(range(42, 72))
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
ARMS = ("A0", "A1", "C1")
Z95 = 1.96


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


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _ci(values: list[float]) -> tuple[float, float, float, float]:
    mean = statistics.fmean(values)
    if len(values) < 2:
        return mean, 0.0, mean, mean
    stddev = statistics.stdev(values)
    half_width = Z95 * stddev / math.sqrt(len(values))
    return mean, stddev, mean - half_width, mean + half_width


def _append_manifest(path: Path, entry: dict[str, Any]) -> None:
    existing = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(existing, list):
        raise ValueError("run_manifest.json must contain an array")
    existing.append(entry)
    path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def run_baseline(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Compare FIFO, class-tiered, and continuous retention priority."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("continuous baseline requires a clean Git worktree")
    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-continuous-baseline-seeds{len(SEEDS)}"
    )
    run_rows: list[dict[str, Any]] = []
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    for seed in SEEDS:
        records = generate_ledger(10_000, seed)
        for arm in ARMS:
            if arm == "C1":
                result = simulate_selection(
                    records,
                    selection=select_continuous(records),
                    arm=arm,
                    q_day=Q_DAY,
                    kms_qps=KMS_QPS,
                    workers=WORKERS,
                    io_bytes_per_second=IO_BYTES_PER_SECOND,
                    timing=timing,
                )
            else:
                result = simulate(
                    records,
                    arm=arm,
                    q_day=Q_DAY,
                    kms_qps=KMS_QPS,
                    workers=WORKERS,
                    io_bytes_per_second=IO_BYTES_PER_SECOND,
                    timing=timing,
                )
            metrics = summarize(records, result)
            row = {
                "measurement_type": "continuous_priority_baseline",
                "seed": seed,
                "arm": arm,
                "backend": "native",
                "scheme": "ml-kem-768-native",
                "q_day": Q_DAY,
                "kms_qps": KMS_QPS,
                "workers": WORKERS,
                "n": metrics["n"],
                "eligible_records": metrics["eligible_records"],
                "excluded_records": metrics["excluded_records"],
                "exclusion_rate": metrics["exclusion_rate"],
                "E_u_record_days": metrics["E_u_record_days"],
                "E_w_days": metrics["E_w_days"],
                "p95_completion_day": metrics["p95_completion_day"],
                "makespan_days": metrics["makespan_days"],
            }
            run_rows.append(row)
            by_arm[arm].append(row)

    summary_rows: list[dict[str, Any]] = []
    for arm, rows in by_arm.items():
        for metric in ("E_w_days", "p95_completion_day", "makespan_days"):
            mean, stddev, ci_low, ci_high = _ci([float(row[metric]) for row in rows])
            summary_rows.append(
                {
                    "arm": arm,
                    "metric": metric,
                    "n_repeats": len(rows),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "ci_method": "normal approximation over synthetic seeds",
                }
            )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / "m2_continuous_baseline_runs.csv"
    summary_path = out / "m2_continuous_baseline_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "continuous_retention_priority_baseline",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "seeds": list(SEEDS),
            "n": 10_000,
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "arms": list(ARMS),
            "io_parameter_status": "assumed model parameter",
        },
        "m1_source": {
            "path": "paper/artifacts/microbench.csv",
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
            "rewrap_p50_us_used": timing.rewrap_us,
            "timing_source": timing.source,
        },
        "artifacts": {
            "runs": str(runs_path.relative_to(REPO_ROOT)),
            "summary": str(summary_path.relative_to(REPO_ROOT)),
        },
    }
    summary_path_json = out / "m2_continuous_baseline_summary.json"
    summary_path_json.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    _append_manifest(
        out / "run_manifest.json",
        {
            "run_id": run_id,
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
            "artifacts": summary["artifacts"]
            | {"summary_json": str(summary_path_json.relative_to(REPO_ROOT))},
        },
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run continuous retention-priority baseline"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_baseline(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
