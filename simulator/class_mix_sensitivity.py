"""M2 sensitivity to synthetic retention-class share mixtures."""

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
    SyntheticRecord,
    WorkloadSpec,
    generate_workload_from_spec,
    ledger_sha256,
)
from .metrics import summarize
from .policy import PolicySelection, select_continuous, select_records
from .scale_sensitivity import select_adaptive_fast
from .scheduler import M1Timing, load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
N = 10_000
SEEDS = tuple(range(42, 72))
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
ARMS = ("A0", "A1", "A2", "A3", "C1")
Z95 = 1.96
METRICS = (
    "E_w_days",
    "p95_completion_day",
    "makespan_days",
    "rewrite_bytes",
    "kms_utilization_pct",
    "io_utilization_pct",
)
CLASS_MIXES = (
    (
        "p5_65_p10_30_p30_05",
        (("P5", 0.65), ("P10", 0.30), ("P30", 0.05)),
        "P5-heavy synthetic class mix",
    ),
    (
        "p5_50_p10_30_p30_20",
        (("P5", 0.50), ("P10", 0.30), ("P30", 0.20)),
        "moderately short-retention-heavy synthetic class mix",
    ),
    (
        "p5_40_p10_40_p30_20",
        (("P5", 0.40), ("P10", 0.40), ("P30", 0.20)),
        "default-reference synthetic class mix",
    ),
    (
        "p5_20_p10_30_p30_50",
        (("P5", 0.20), ("P10", 0.30), ("P30", 0.50)),
        "long-retention-heavy synthetic class mix",
    ),
    (
        "p5_15_p10_25_p30_60",
        (("P5", 0.15), ("P10", 0.25), ("P30", 0.60)),
        "P30-heavy synthetic class mix",
    ),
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


def _selection(records: list[SyntheticRecord], arm: str, q_day: int) -> PolicySelection:
    if arm == "C1":
        return select_continuous(records)
    if arm == "A3":
        return select_adaptive_fast(records, q_day)
    return select_records(records, arm, q_day)


def _run_arm(
    records: list[SyntheticRecord], *, arm: str, timing: M1Timing
) -> dict[str, Any]:
    selection = _selection(records, arm, Q_DAY)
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
        "measurement_type": "m2_class_mix_sensitivity",
        "mix": "",
        "p5_share": "",
        "p10_share": "",
        "p30_share": "",
        "seed": "",
        "n": len(records),
        "arm": arm,
        "backend": "native",
        "scheme": "ml-kem-768-native",
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "class_count_p5": sum(record.retention_class == "P5" for record in records),
        "class_count_p10": sum(record.retention_class == "P10" for record in records),
        "class_count_p30": sum(record.retention_class == "P30" for record in records),
        "eligible_records": metrics["eligible_records"],
        "excluded_records": metrics["excluded_records"],
        "exclusion_rate": metrics["exclusion_rate"],
        "E_w_days": metrics["E_w_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "rewrite_bytes": metrics["rewrite_bytes"],
        "payload_bytes_rewritten": metrics["payload_bytes_rewritten"],
        "kms_utilization_pct": metrics["kms_utilization_pct"],
        "io_utilization_pct": metrics["io_utilization_pct"],
        "workload_parameter_status": "assumed synthetic scenario",
    }


def _specs() -> tuple[WorkloadSpec, ...]:
    return tuple(
        WorkloadSpec(
            name=name,
            class_shares=shares,
            payload_median_bytes=4096,
            payload_sigma=1.0,
            expiry_mode="baseline",
            description=description,
        )
        for name, shares, description in CLASS_MIXES
    )


def run_class_mix(
    out: Path = ARTIFACTS,
    seeds: tuple[int, ...] = SEEDS,
    artifact_prefix: str = "m2_class_mix",
) -> dict[str, Any]:
    """Run A0/A1/A2/A3/C1 over five assumed class-share scenarios."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("class-mix sensitivity requires a clean Git worktree")
    if not seeds:
        raise ValueError("at least one repeat seed is required")
    if not artifact_prefix or "/" in artifact_prefix or "\\" in artifact_prefix:
        raise ValueError("artifact_prefix must be a non-empty file stem")

    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-{artifact_prefix}-n{N}-mixes{len(CLASS_MIXES)}"
        f"-seeds{len(seeds)}"
    )
    run_rows: list[dict[str, Any]] = []
    by_mix_arm: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    specs = _specs()
    for spec in specs:
        shares = dict(spec.class_shares)
        for seed in seeds:
            records = generate_workload_from_spec(N, seed, spec)
            digest = ledger_sha256(records)
            for arm in ARMS:
                row = _run_arm(records, arm=arm, timing=timing)
                row.update(
                    {
                        "mix": spec.name,
                        "p5_share": shares["P5"],
                        "p10_share": shares["P10"],
                        "p30_share": shares["P30"],
                        "seed": seed,
                        "ledger_sha256": digest,
                    }
                )
                run_rows.append(row)
                by_mix_arm[(spec.name, arm)].append(row)

    summary_rows: list[dict[str, Any]] = []
    for (mix, arm), rows in by_mix_arm.items():
        for metric in METRICS:
            values = [float(row[metric]) for row in rows]
            mean, stddev, ci_low, ci_high = _ci(values)
            summary_rows.append(
                {
                    "mix": mix,
                    "p5_share": rows[0]["p5_share"],
                    "p10_share": rows[0]["p10_share"],
                    "p30_share": rows[0]["p30_share"],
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
        excluded = sum(int(row["excluded_records"]) for row in rows)
        trials = sum(int(row["n"]) for row in rows)
        rate, low, high = _wilson(excluded, trials)
        summary_rows.append(
            {
                "mix": mix,
                "p5_share": rows[0]["p5_share"],
                "p10_share": rows[0]["p10_share"],
                "p30_share": rows[0]["p30_share"],
                "arm": arm,
                "metric": "exclusion_rate",
                "n": N,
                "n_repeats": len(rows),
                "mean": rate,
                "stddev": "",
                "ci95_low": low,
                "ci95_high": high,
                "ci_method": "Wilson 95% CI pooled over synthetic records",
                "workload_parameter_status": "assumed synthetic scenario",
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
        "measurement_type": "m2_class_mix_sensitivity",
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
            "mixes": [name for name, _, _ in CLASS_MIXES],
            "arms": list(ARMS),
            "payload_median_bytes": 4096,
            "payload_sigma": 1.0,
            "expiry_mode": "baseline",
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "workload_parameter_status": "assumed synthetic scenario",
            "statistical_interpretation": (
                "deterministic synthetic-seed robustness within each class mix, "
                "not population inference"
            ),
        },
        "workload_specs": {spec.name: asdict(spec) for spec in specs},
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
        description="Run retention-class share mixture sensitivity"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument(
        "--seeds",
        default=",".join(str(seed) for seed in SEEDS),
        help="comma-separated deterministic workload seeds",
    )
    parser.add_argument(
        "--prefix",
        default="m2_class_mix",
        help="artifact filename stem",
    )
    args = parser.parse_args()
    try:
        seeds = tuple(
            int(item.strip()) for item in args.seeds.split(",") if item.strip()
        )
        summary = run_class_mix(args.out, seeds=seeds, artifact_prefix=args.prefix)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
