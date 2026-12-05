"""M2 factorization of adaptive ordering and payload rotation costs."""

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

from .ledger import SyntheticRecord, generate_ledger, ledger_sha256
from .metrics import summarize
from .policy import ARM_DEFINITIONS, PolicySelection, select_records
from .scale_sensitivity import select_adaptive_fast
from .scheduler import M1Timing, load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
DEFAULT_SEEDS = tuple(range(42, 47))
N = 10_000
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
ARMS = (
    "A0",
    "A1",
    "A2",
    "A3",
    "A3-order-only",
    "A2-rotate",
    "A3-full",
)
FACTOR_ARM_DEFINITIONS = {
    "A3-order-only": (
        "A3 adaptive risk-per-rewrite-byte order among A2-eligible records; "
        "DEK-only rewrap"
    ),
    "A2-rotate": (
        "A2 tiered order among A2-eligible records; "
        "payload rotation plus wrapped-DEK rewrite"
    ),
    "A3-full": (
        "A3 adaptive risk-per-rewrite-byte order and payload rotation "
        "among A2-eligible records"
    ),
}
METRICS = (
    "E_w_days",
    "E_u_record_days",
    "p95_completion_day",
    "p95_eligible_completion_day",
    "makespan_days",
    "rewrite_bytes",
    "payload_bytes_rewritten",
    "kms_utilization_pct",
    "io_utilization_pct",
)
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


def _wilson(successes: int, trials: int) -> tuple[float, float, float]:
    if trials == 0:
        return 0.0, 0.0, 0.0
    proportion = successes / trials
    denominator = 1.0 + Z95**2 / trials
    centre = proportion + Z95**2 / (2.0 * trials)
    spread = Z95 * math.sqrt(
        proportion * (1.0 - proportion) / trials + Z95**2 / (4.0 * trials**2)
    )
    return proportion, (centre - spread) / denominator, (centre + spread) / denominator


def select_factorization(
    records: list[SyntheticRecord], arm: str, q_day: int
) -> PolicySelection:
    """Return a baseline or factorized deterministic policy selection."""

    if arm not in ARMS:
        raise ValueError(f"unknown arm: {arm}")
    if arm == "A3":
        return select_adaptive_fast(records, q_day)
    if arm in {"A0", "A1", "A2"}:
        return select_records(records, arm, q_day)

    base_arm = "A3" if arm in {"A3-order-only", "A3-full"} else "A2"
    base = (
        select_adaptive_fast(records, q_day)
        if base_arm == "A3"
        else select_records(records, base_arm, q_day)
    )
    return PolicySelection(
        ordered=base.ordered,
        eligible_ids=base.eligible_ids,
        excluded_ids=base.excluded_ids,
        rotation=arm != "A3-order-only",
        definition=FACTOR_ARM_DEFINITIONS[arm],
    )


def _run_arm(
    records: list[SyntheticRecord], *, arm: str, timing: M1Timing
) -> dict[str, Any]:
    selection = select_factorization(records, arm, Q_DAY)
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
        "measurement_type": "m2_arm_factorization",
        "arm": arm,
        "ordering_component": (
            "adaptive"
            if arm in {"A3", "A3-order-only", "A3-full"}
            else "tiered" if arm in {"A1", "A2", "A2-rotate"} else "fifo"
        ),
        "rotation": selection.rotation,
        "seed": "",
        "n": len(records),
        "backend": "native",
        "scheme": "ml-kem-768-native",
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "eligible_records": metrics["eligible_records"],
        "excluded_records": metrics["excluded_records"],
        "exclusion_rate": metrics["exclusion_rate"],
        "E_u_record_days": metrics["E_u_record_days"],
        "E_w_days": metrics["E_w_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "p95_eligible_completion_day": metrics["p95_eligible_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "rewrite_bytes": metrics["rewrite_bytes"],
        "payload_bytes_rewritten": metrics["payload_bytes_rewritten"],
        "kms_utilization_pct": metrics["kms_utilization_pct"],
        "io_utilization_pct": metrics["io_utilization_pct"],
        "policy_definition": metrics["policy_definition"],
    }


def run_factorization(
    out: Path = ARTIFACTS,
    seeds: tuple[int, ...] = DEFAULT_SEEDS,
    artifact_prefix: str = "m2_arm_factorization",
) -> dict[str, Any]:
    """Run A3 ordering/rotation factorization at the registered M2 condition."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("arm factorization requires a clean Git worktree")
    if not seeds:
        raise ValueError("at least one repeat seed is required")
    if not artifact_prefix or "/" in artifact_prefix or "\\" in artifact_prefix:
        raise ValueError("artifact_prefix must be a non-empty file stem")

    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-{artifact_prefix}-n{N}-seeds{len(seeds)}"
    )
    run_rows: list[dict[str, Any]] = []
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    for seed in seeds:
        records = generate_ledger(N, seed)
        digest = ledger_sha256(records)
        for arm in ARMS:
            row = _run_arm(records, arm=arm, timing=timing)
            row["seed"] = seed
            row["ledger_sha256"] = digest
            run_rows.append(row)
            by_arm[arm].append(row)

    summary_rows: list[dict[str, Any]] = []
    for arm, rows in by_arm.items():
        for metric in METRICS:
            values = [float(row[metric]) for row in rows]
            mean, stddev, ci_low, ci_high = _ci(values)
            summary_rows.append(
                {
                    "arm": arm,
                    "ordering_component": rows[0]["ordering_component"],
                    "rotation": rows[0]["rotation"],
                    "metric": metric,
                    "n": N,
                    "n_repeats": len(rows),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "ci_method": "normal approximation over synthetic seeds",
                    "parameter_status": "registered M2 condition",
                }
            )
        excluded = sum(int(row["excluded_records"]) for row in rows)
        trials = sum(int(row["n"]) for row in rows)
        rate, low, high = _wilson(excluded, trials)
        summary_rows.append(
            {
                "arm": arm,
                "ordering_component": rows[0]["ordering_component"],
                "rotation": rows[0]["rotation"],
                "metric": "exclusion_rate",
                "n": N,
                "n_repeats": len(rows),
                "mean": rate,
                "stddev": "",
                "ci95_low": low,
                "ci95_high": high,
                "ci_method": "Wilson 95% CI pooled over synthetic records",
                "parameter_status": "registered M2 condition",
            }
        )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / f"{artifact_prefix}_runs.csv"
    summary_path = out / f"{artifact_prefix}_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "m2_arm_factorization",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n": N,
            "seeds": list(seeds),
            "arms": list(ARMS),
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "comparison": (
                "ordering and payload-rotation factors are varied while "
                "A2 eligibility is held fixed for factor arms"
            ),
            "parameter_status": "registered M2 condition",
        },
        "arm_definitions": ARM_DEFINITIONS | FACTOR_ARM_DEFINITIONS,
        "m1_source": {
            "path": str(M1_CSV.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
            "wrap_p50_us": timing.wrap_us,
            "unwrap_p50_us": timing.unwrap_us,
            "rewrap_p50_us_used": timing.rewrap_us,
            "timing_source": timing.source,
            "wrapped_dek_bytes": timing.wrapped_dek_bytes,
        },
        "artifacts": {
            "runs": str(runs_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "summary": str(summary_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    }
    json_path = out / f"{artifact_prefix}_summary.json"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_path = out / "run_manifest.json"
    existing = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.exists()
        else []
    )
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
        description="Factorize M2 adaptive ordering and payload rotation"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument(
        "--seeds",
        default=",".join(str(seed) for seed in DEFAULT_SEEDS),
        help="comma-separated deterministic ledger seeds",
    )
    parser.add_argument(
        "--prefix",
        default="m2_arm_factorization",
        help="artifact filename stem",
    )
    args = parser.parse_args()
    try:
        seeds = tuple(
            int(item.strip()) for item in args.seeds.split(",") if item.strip()
        )
        summary = run_factorization(args.out, seeds=seeds, artifact_prefix=args.prefix)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
