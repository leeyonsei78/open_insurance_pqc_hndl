"""M2 workload-scale sensitivity with an equivalent fast A3 ordering check."""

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
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ledger import generate_ledger
from .metrics import summarize
from .policy import ARM_DEFINITIONS, PolicySelection, select_continuous, select_records
from .scheduler import load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
N_VALUES = (1_000, 10_000, 100_000)
SEEDS = (42, 43, 44, 45, 46)
ARMS = ("A0", "A1", "A2", "A3", "C1")
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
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


def select_adaptive_fast(records: list[Any], q_day: int) -> PolicySelection:
    """Equivalent O(n log n) implementation of the registered A3 order."""

    tiered = sorted(
        records,
        key=lambda record: (
            {"P30": 0, "P10": 1, "P5": 2}[record.retention_class],
            record.expires_at,
            record.record_id,
        ),
    )
    eligible_records = [record for record in tiered if record.expiry_year > q_day]
    excluded = frozenset(
        record.record_id for record in records if record.expiry_year <= q_day
    )
    eligible = frozenset(record.record_id for record in eligible_records)
    typical_payload = (
        statistics.median(record.payload_bytes for record in eligible_records)
        if eligible_records
        else 1
    )
    ordered = tuple(
        sorted(
            eligible_records,
            key=lambda record: (
                -record.remaining_years
                / (1.0 + record.payload_bytes / typical_payload),
                record.expires_at,
                record.record_id,
            ),
        )
    )
    return PolicySelection(
        ordered,
        eligible,
        excluded,
        True,
        ARM_DEFINITIONS["A3"],
    )


def _selection(records: list[Any], arm: str) -> PolicySelection:
    if arm == "C1":
        return select_continuous(records)
    if arm == "A3":
        return select_adaptive_fast(records, Q_DAY)
    return select_records(records, arm, Q_DAY)


def _run_arm(records: list[Any], *, arm: str, timing: Any) -> dict[str, Any]:
    started = time.perf_counter_ns()
    selection = _selection(records, arm)
    selection_wall_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    started = time.perf_counter_ns()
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
    simulation_wall_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    metrics = summarize(records, result)
    return {
        "measurement_type": "m2_scale_sensitivity",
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
        "exclusion_rate": metrics["exclusion_rate"],
        "E_w_days": metrics["E_w_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "kms_utilization_pct": metrics["kms_utilization_pct"],
        "io_utilization_pct": metrics["io_utilization_pct"],
        "rewrite_bytes": metrics["rewrite_bytes"],
        "selection_wall_ms": selection_wall_ms,
        "simulation_wall_ms": simulation_wall_ms,
    }


def run_sensitivity(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Run scale sensitivity at the five pre-registered seeds."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("scale sensitivity requires a clean Git worktree")
    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-scale-sensitivity-n{min(N_VALUES)}-{max(N_VALUES)}"
        f"-seeds{len(SEEDS)}"
    )
    run_rows: list[dict[str, Any]] = []
    a3_equivalence: list[dict[str, Any]] = []
    for n in N_VALUES:
        for seed in SEEDS:
            records = generate_ledger(n, seed)
            if n == min(N_VALUES):
                regular = select_records(records, "A3", Q_DAY)
                fast = select_adaptive_fast(records, Q_DAY)
                if tuple(item.record_id for item in regular.ordered) != tuple(
                    item.record_id for item in fast.ordered
                ):
                    raise AssertionError("fast A3 ordering is not equivalent")
                a3_equivalence.append(
                    {
                        "n": n,
                        "seed": seed,
                        "equivalent": True,
                        "checked_against": "simulator.policy.select_records(A3)",
                    }
                )
            for arm in ARMS:
                row = _run_arm(records, arm=arm, timing=timing)
                row["seed"] = seed
                run_rows.append(row)

    grouped: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in run_rows:
        grouped[(int(row["n"]), row["arm"])].append(row)
    summary_rows: list[dict[str, Any]] = []
    for (n, arm), rows in grouped.items():
        for metric in (
            "E_w_days",
            "makespan_days",
            "selection_wall_ms",
            "simulation_wall_ms",
        ):
            mean, stddev, ci_low, ci_high = _ci([float(row[metric]) for row in rows])
            summary_rows.append(
                {
                    "n": n,
                    "arm": arm,
                    "metric": metric,
                    "n_repeats": len(rows),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "ci_method": "normal approximation over five synthetic seeds",
                    "scale_parameter_status": "assumed model workload size",
                }
            )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / "m2_scale_sensitivity_runs.csv"
    summary_path = out / "m2_scale_sensitivity_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    equivalence_path = out / "m2_scale_a3_equivalence.csv"
    _write_csv(equivalence_path, a3_equivalence)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "m2_workload_scale_sensitivity",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n_values": list(N_VALUES),
            "seeds": list(SEEDS),
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "arms": list(ARMS),
            "scale_parameter_status": "assumed model workload size",
            "a3_ordering_check": (
                "fast O(n log n) order checked against registered implementation "
                f"for n={min(N_VALUES)} and all five seeds"
            ),
            "wall_clock_status": "host-specific implementation-cost indicator",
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
            "a3_equivalence": str(equivalence_path.relative_to(REPO_ROOT)).replace(
                "\\", "/"
            ),
        },
    }
    json_path = out / "m2_scale_sensitivity_summary.json"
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
    parser = argparse.ArgumentParser(description="Run M2 workload scale sensitivity")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_sensitivity(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
