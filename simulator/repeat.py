"""M2 repeat, confidence-interval, and residual-confidentiality sensitivity runs."""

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
from .policy import ARMS
from .scheduler import load_m1_timing, simulate

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
REPEAT_SEEDS = (42, 43, 44, 45, 46)
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
RHO_VALUES = (0.0, 0.25, 0.5, 1.0)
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
    fields = list(rows[0])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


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


def _effective_ew(records: list[Any], result: Any, residual_fraction: float) -> float:
    completion_by_id = {item.record_id: item for item in result.completions}
    denominator = sum(record.remaining_years for record in records)
    makespan_days = result.makespan_seconds / 86400.0
    numerator = 0.0
    for record in records:
        completion = completion_by_id[record.record_id]
        exposure_days = (
            completion.completion_seconds / 86400.0
            if completion.eligible
            else residual_fraction * makespan_days
        )
        numerator += record.remaining_years * exposure_days
    return numerator / denominator if denominator else 0.0


def run_repeats(
    out: Path = ARTIFACTS,
    seeds: tuple[int, ...] = REPEAT_SEEDS,
    artifact_prefix: str = "m2_repeat",
) -> dict[str, Any]:
    """Run synthetic seeds and rho policy sensitivity."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("M2 repeat runs require a clean Git worktree")
    if not seeds:
        raise ValueError("at least one repeat seed is required")
    if not artifact_prefix or "/" in artifact_prefix or "\\" in artifact_prefix:
        raise ValueError("artifact_prefix must be a non-empty file stem")
    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-{artifact_prefix}-seeds{len(seeds)}"
    )
    run_rows: list[dict[str, Any]] = []
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    rho_rows: list[dict[str, Any]] = []
    for seed in seeds:
        records = generate_ledger(10_000, seed)
        for arm in ARMS:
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
                "measurement_type": "simulation_repeat",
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
            for rho in RHO_VALUES:
                rho_rows.append(
                    {
                        "measurement_type": "assumption_sensitivity",
                        "seed": seed,
                        "arm": arm,
                        "q_day": Q_DAY,
                        "kms_qps": KMS_QPS,
                        "workers": WORKERS,
                        "rho": rho,
                        "n": metrics["n"],
                        "eligible_records": metrics["eligible_records"],
                        "excluded_records": metrics["excluded_records"],
                        "exclusion_rate": metrics["exclusion_rate"],
                        "E_w_baseline_days": metrics["E_w_days"],
                        "E_w_effective_days": _effective_ew(records, result, rho),
                        "rho_semantics": (
                            "fraction of excluded-record exposure retained; "
                            "rho=0 is the A2/A3 policy assumption"
                        ),
                    }
                )

    summary_rows: list[dict[str, Any]] = []
    for arm, rows in by_arm.items():
        for metric in (
            "E_u_record_days",
            "E_w_days",
            "p95_completion_day",
            "makespan_days",
        ):
            values = [float(row[metric]) for row in rows]
            mean = statistics.fmean(values)
            stddev = statistics.stdev(values)
            half_width = Z95 * stddev / math.sqrt(len(values))
            summary_rows.append(
                {
                    "arm": arm,
                    "metric": metric,
                    "n_repeats": len(values),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": mean - half_width,
                    "ci95_high": mean + half_width,
                    "ci_method": "normal approximation over independent seeds",
                }
            )
        excluded = sum(int(row["excluded_records"]) for row in rows)
        trials = sum(int(row["n"]) for row in rows)
        rate, low, high = _wilson(excluded, trials)
        summary_rows.append(
            {
                "arm": arm,
                "metric": "exclusion_rate",
                "n_repeats": len(rows),
                "mean": rate,
                "stddev": "",
                "ci95_low": low,
                "ci95_high": high,
                "ci_method": "Wilson 95% CI pooled over synthetic records",
            }
        )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / f"{artifact_prefix}_runs.csv"
    summary_path = out / f"{artifact_prefix}_summary.csv"
    rho_path = out / f"{artifact_prefix}_rho_sensitivity.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    _write_csv(rho_path, rho_rows)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "simulation_repeat_and_assumption_sensitivity",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "seeds": list(seeds),
            "n": 10_000,
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "rho_values": list(RHO_VALUES),
            "ci_z": Z95,
            "io_parameter_status": "assumed model parameter",
        },
        "m1_source": {
            "path": "paper/artifacts/microbench.csv",
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
            "wrap_p50_us": timing.wrap_us,
            "unwrap_p50_us": timing.unwrap_us,
            "rewrap_p50_us_used": timing.rewrap_us,
            "timing_source": timing.source,
        },
        "artifacts": {
            "runs": str(runs_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "summary": str(summary_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "rho": str(rho_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    }
    summary_path_json = out / f"{artifact_prefix}_summary.json"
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
            | {
                "summary_json": str(summary_path_json.relative_to(REPO_ROOT)).replace(
                    "\\", "/"
                )
            },
        },
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run M2 repeats and rho sensitivity")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument(
        "--seeds",
        default=",".join(str(seed) for seed in REPEAT_SEEDS),
        help="comma-separated deterministic ledger seeds",
    )
    parser.add_argument(
        "--prefix",
        default="m2_repeat",
        help="artifact filename stem (default: m2_repeat)",
    )
    args = parser.parse_args()
    try:
        seeds = tuple(
            int(item.strip()) for item in args.seeds.split(",") if item.strip()
        )
        summary = run_repeats(
            args.out,
            seeds=seeds,
            artifact_prefix=args.prefix,
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
