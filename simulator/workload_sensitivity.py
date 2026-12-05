"""M2 sensitivity across independent synthetic workload models."""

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
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ledger import (
    WORKLOAD_SPECS,
    generate_workload,
    workload_profiles,
)
from .metrics import summarize
from .policy import PolicySelection, select_continuous, select_records
from .scale_sensitivity import select_adaptive_fast
from .scheduler import load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
N = 10_000
SEEDS = tuple(range(42, 72))
PROFILES = workload_profiles()
ARMS = ("A0", "A1", "A2", "A3", "C1")
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
Z95 = 1.96
METRICS = (
    "E_w_days",
    "p95_completion_day",
    "makespan_days",
    "exclusion_rate",
    "rewrite_bytes",
    "kms_utilization_pct",
    "io_utilization_pct",
)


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


def _selection(records: list[Any], arm: str) -> PolicySelection:
    if arm == "C1":
        return select_continuous(records)
    if arm == "A3":
        return select_adaptive_fast(records, Q_DAY)
    return select_records(records, arm, Q_DAY)


def _run_arm(records: list[Any], *, arm: str, timing: Any) -> dict[str, Any]:
    selection = _selection(records, arm)
    result = simulate_selection(
        records,
        selection=selection,
        arm=arm,
        q_day=Q_DAY,
        kms_qps=KMS_QPS,
        workers=WORKERS,
        io_bytes_per_second=IO_BYTES_PER_SECOND,
        timing=timing,
    )
    metrics = summarize(records, result)
    return {
        "measurement_type": "m2_workload_model_sensitivity",
        "profile": "",
        "seed": "",
        "n": len(records),
        "arm": arm,
        "backend": "native",
        "scheme": "ml-kem-768-native",
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "eligible_records": metrics["eligible_records"],
        "excluded_records": metrics["excluded_records"],
        "E_w_days": metrics["E_w_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "exclusion_rate": metrics["exclusion_rate"],
        "rewrite_bytes": metrics["rewrite_bytes"],
        "kms_utilization_pct": metrics["kms_utilization_pct"],
        "io_utilization_pct": metrics["io_utilization_pct"],
    }


def run_sensitivity(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Run the same M2 policies across independent synthetic profiles."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("workload sensitivity requires a clean Git worktree")
    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-workload-sensitivity-n{N}-profiles{len(PROFILES)}"
        f"-seeds{len(SEEDS)}"
    )
    run_rows: list[dict[str, Any]] = []
    for profile in PROFILES:
        for seed in SEEDS:
            records = generate_workload(N, seed, profile)
            for arm in ARMS:
                row = _run_arm(records, arm=arm, timing=timing)
                row["profile"] = profile
                row["seed"] = seed
                run_rows.append(row)

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in run_rows:
        grouped[(row["profile"], row["arm"])].append(row)
    summary_rows: list[dict[str, Any]] = []
    for (profile, arm), rows in grouped.items():
        for metric in METRICS:
            mean, stddev, ci_low, ci_high = _ci([float(row[metric]) for row in rows])
            summary_rows.append(
                {
                    "profile": profile,
                    "arm": arm,
                    "metric": metric,
                    "n": N,
                    "n_repeats": len(rows),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "ci_method": "normal approximation over 30 synthetic seeds",
                    "workload_parameter_status": "assumed synthetic scenario",
                }
            )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / "m2_workload_sensitivity_runs.csv"
    summary_path = out / "m2_workload_sensitivity_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "m2_independent_workload_model_sensitivity",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n": N,
            "seeds": list(SEEDS),
            "profiles": list(PROFILES),
            "arms": list(ARMS),
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "workload_parameter_status": "assumed synthetic scenario",
            "statistical_interpretation": (
                "deterministic synthetic-seed robustness within each workload "
                "profile, not population inference"
            ),
        },
        "workload_profiles": {
            name: asdict(spec) for name, spec in WORKLOAD_SPECS.items()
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
    json_path = out / "m2_workload_sensitivity_summary.json"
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
        description="Run independent synthetic workload-model sensitivity"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_sensitivity(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
