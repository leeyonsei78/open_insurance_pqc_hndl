"""Small-N exact scheduling oracle for validating policy orderings."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import itertools
import json
import math
import os
import platform
import statistics
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .ledger import SyntheticRecord, generate_ledger
from .metrics import summarize
from .policy import PolicySelection, select_continuous, select_records
from .scheduler import M1Timing, load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
N_VALUES = (5, 6, 7, 8)
SEEDS = (42, 43, 44, 45, 46)
ARMS = ("A0", "A1", "A2", "A3", "B1", "C1")
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
Z95 = 1.96
FLOAT_TOLERANCE = 1e-12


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


def _selection(records: list[SyntheticRecord], arm: str) -> PolicySelection:
    if arm == "C1":
        return select_continuous(records)
    return select_records(records, arm, Q_DAY)


def _simulate_order(
    records: list[SyntheticRecord],
    selection: PolicySelection,
    order: Iterable[SyntheticRecord],
    timing: M1Timing,
) -> float:
    candidate = PolicySelection(
        tuple(order),
        selection.eligible_ids,
        selection.excluded_ids,
        selection.rotation,
        selection.definition,
    )
    result = simulate_selection(
        records,
        selection=candidate,
        arm="oracle",
        q_day=Q_DAY,
        kms_qps=KMS_QPS,
        workers=WORKERS,
        io_bytes_per_second=IO_BYTES_PER_SECOND,
        timing=timing,
    )
    return float(summarize(records, result)["E_w_days"])


def exact_oracle(
    records: list[SyntheticRecord],
    *,
    arm: str,
    timing: M1Timing,
) -> dict[str, float | int | bool]:
    """Enumerate all eligible orders under one policy's fixed feasible set."""

    selection = _selection(records, arm)
    baseline_ew = _simulate_order(records, selection, selection.ordered, timing)
    best_ew = math.inf
    better_than_baseline = 0
    permutations = 0
    for order in itertools.permutations(selection.ordered):
        permutations += 1
        value = _simulate_order(records, selection, order, timing)
        if value < best_ew:
            best_ew = value
        if value < baseline_ew - FLOAT_TOLERANCE:
            better_than_baseline += 1
    relative_gap = (baseline_ew - best_ew) / baseline_ew if baseline_ew else 0.0
    return {
        "eligible_records": len(selection.eligible_ids),
        "excluded_records": len(selection.excluded_ids),
        "permutations": permutations,
        "baseline_E_w_days": baseline_ew,
        "oracle_E_w_days": best_ew,
        "relative_gap": relative_gap,
        "baseline_rank": better_than_baseline + 1,
        "baseline_is_optimal": relative_gap <= FLOAT_TOLERANCE,
    }


def run_oracle(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Run exact small-N enumeration over registered policies."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("exact oracle requires a clean Git worktree")
    out = out.resolve()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M2-exact-oracle-n{min(N_VALUES)}-{max(N_VALUES)}"
        f"-seeds{len(SEEDS)}"
    )
    run_rows: list[dict[str, Any]] = []
    for n in N_VALUES:
        for seed in SEEDS:
            records = generate_ledger(n, seed)
            for arm in ARMS:
                result = exact_oracle(records, arm=arm, timing=timing)
                run_rows.append(
                    {
                        "measurement_type": "m2_exact_small_n_oracle",
                        "n": n,
                        "seed": seed,
                        "arm": arm,
                        "backend": "native",
                        "scheme": "ml-kem-768-native",
                        "q_day": Q_DAY,
                        "kms_qps": KMS_QPS,
                        "workers": WORKERS,
                        "io_bytes_per_second": IO_BYTES_PER_SECOND,
                        **result,
                        "oracle_scope": (
                            "same eligible/excluded set, rotation flag, and "
                            "simulator resource parameters; order only varied"
                        ),
                    }
                )

    grouped: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in run_rows:
        grouped[(row["arm"], row["n"])].append(row)
    summary_rows: list[dict[str, Any]] = []
    for (arm, n), rows in grouped.items():
        for metric in (
            "baseline_E_w_days",
            "oracle_E_w_days",
            "relative_gap",
            "baseline_rank",
        ):
            values = [float(row[metric]) for row in rows]
            mean, stddev, ci_low, ci_high = _ci(values)
            summary_rows.append(
                {
                    "arm": arm,
                    "n": n,
                    "metric": metric,
                    "n_repeats": len(rows),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "ci_method": "normal approximation over synthetic seeds",
                    "oracle_scope": (
                        "fixed policy feasible set; all eligible orderings enumerated"
                    ),
                }
            )

    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / "m2_exact_oracle_runs.csv"
    summary_path = out / "m2_exact_oracle_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "m2_exact_small_n_oracle",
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
            "enumeration": "all permutations of each arm's eligible records",
            "scope": (
                "small-N order validation, not a full-scale global optimum; "
                "selection and rotation flags are held fixed per arm"
            ),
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
    summary_json_path = out / "m2_exact_oracle_summary.json"
    summary_json_path.write_text(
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
                "summary_json": str(summary_json_path.relative_to(REPO_ROOT)).replace(
                    "\\", "/"
                )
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
    parser = argparse.ArgumentParser(description="Run the small-N exact oracle")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_oracle(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
