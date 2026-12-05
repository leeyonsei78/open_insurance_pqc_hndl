"""M2 sensitivity analysis for scheduler worker parallelism."""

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
from collections import defaultdict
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
WORKER_VALUES = (1, 4)
ARMS = ("A0", "A1", "A2", "A3", "C1")
Q_DAY = 2033
KMS_QPS = 200
IO_BYTES_PER_SECOND = 5_000_000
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


def _run_arm(
    records: list[Any],
    *,
    arm: str,
    workers: int,
    timing: Any,
) -> dict[str, Any]:
    kwargs = {
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": workers,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "timing": timing,
    }
    if arm == "C1":
        result = simulate_selection(
            records,
            selection=select_continuous(records),
            arm=arm,
            **kwargs,
        )
    else:
        result = simulate(records, arm=arm, **kwargs)
    metrics = summarize(records, result)
    return {
        "measurement_type": "m2_worker_sensitivity",
        "seed": "",
        "arm": arm,
        "backend": "native",
        "scheme": "ml-kem-768-native",
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": workers,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "n": metrics["n"],
        "eligible_records": metrics["eligible_records"],
        "excluded_records": metrics["excluded_records"],
        "exclusion_rate": metrics["exclusion_rate"],
        "E_w_days": metrics["E_w_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "kms_utilization_pct": metrics["kms_utilization_pct"],
        "cpu_utilization_pct": metrics["cpu_utilization_pct"],
        "io_utilization_pct": metrics["io_utilization_pct"],
        "rewrite_bytes": metrics["rewrite_bytes"],
    }


def run_sensitivity(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Run 30-seed sensitivity over one and four scheduler workers."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("worker sensitivity requires a clean Git worktree")
    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-worker-sensitivity-seeds{len(SEEDS)}"
    )
    run_rows: list[dict[str, Any]] = []
    for seed in SEEDS:
        records = generate_ledger(10_000, seed)
        for workers in WORKER_VALUES:
            for arm in ARMS:
                row = _run_arm(records, arm=arm, workers=workers, timing=timing)
                row["seed"] = seed
                run_rows.append(row)

    grouped: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in run_rows:
        grouped[(int(row["workers"]), row["arm"])].append(row)
    summary_rows: list[dict[str, Any]] = []
    metrics = (
        "E_w_days",
        "makespan_days",
        "kms_utilization_pct",
        "cpu_utilization_pct",
        "io_utilization_pct",
    )
    for (workers, arm), rows in grouped.items():
        for metric in metrics:
            mean, stddev, ci_low, ci_high = _ci([float(row[metric]) for row in rows])
            summary_rows.append(
                {
                    "workers": workers,
                    "arm": arm,
                    "metric": metric,
                    "n_repeats": len(rows),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "ci_method": "normal approximation over synthetic seeds",
                    "workers_parameter_status": "assumed model parameter",
                }
            )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / "m2_worker_sensitivity_runs.csv"
    summary_path = out / "m2_worker_sensitivity_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "m2_worker_parallelism_sensitivity",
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
            "workers": list(WORKER_VALUES),
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "arms": list(ARMS),
            "workers_parameter_status": "assumed model parameter",
        },
        "m1_source": {
            "path": "paper/artifacts/microbench.csv",
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
            "rewrap_p50_us_used": timing.rewrap_us,
            "timing_source": timing.source,
        },
        "artifacts": {
            "runs": str(runs_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "summary": str(summary_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    }
    json_path = out / "m2_worker_sensitivity_summary.json"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_path = out / "run_manifest.json"
    existing = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(existing, list):
        raise ValueError("run_manifest.json must contain an array")
    existing.append(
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
        description="Run M2 worker parallelism sensitivity"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_sensitivity(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
