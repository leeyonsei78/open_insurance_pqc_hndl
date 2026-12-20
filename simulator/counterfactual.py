"""Counterfactual decomposition of the A2 expiry-exclusion benefit.

This script does not add a new pre-registered hypothesis. It recomputes, on
the registered synthetic ledger (N = 10,000, seeds 42-46, Q-day 2033, KMS
200 QPS, one worker, assumed IO 5 MB/s), four counterfactual orderings next
to the registered A0, A1 and A2 arms:

- ``A1-class-only``: P30, then P10, then P5, with record-id order inside each
  class and no expiry exclusion (the A1 tier key with the expiry term
  removed). This isolates the class-priority part of A1 from the
  within-class earliest-expiry rule.
- ``FIFO-over-eligible``: the A2 eligible set (records expiring after Q-day)
  in the original ledger order, with no tiering and no within-set ordering.
  This isolates the eligibility (exclusion) effect from A2's ordering.
- ``WSPT-over-eligible``: the A2 eligible set ordered by descending
  remaining retention (the single-stage Smith/WSPT order of Section 3.5).

The registered arms (A0, A1, A2) are recomputed here only as anchors so that
the counterfactual values are shown against numbers reproduced in the same
run; they are expected to match ``m2_repeat_summary.csv``.

Usage:
    python -m simulator.counterfactual [--out paper/artifacts]
"""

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

from .ledger import SyntheticRecord, generate_ledger
from .metrics import summarize
from .policy import PolicySelection, select_records
from .scheduler import load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
N_RECORDS = 10_000
SEEDS = (42, 43, 44, 45, 46)
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
Z95 = 1.96

CF_ARMS = (
    "A0",
    "A1",
    "A1-class-only",
    "A2",
    "FIFO-over-eligible",
    "WSPT-over-eligible",
)
CLASS_RANK = {"P30": 0, "P10": 1, "P5": 2}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git_snapshot() -> tuple[str, bool]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO_ROOT, capture_output=True,
        text=True, check=True,
    ).stdout
    return commit, bool(status.strip())


def _selection(records: list[SyntheticRecord], arm: str) -> PolicySelection:
    if arm in ("A0", "A1", "A2"):
        return select_records(records, arm, Q_DAY)

    all_ids = frozenset(record.record_id for record in records)
    excluded_records = [record for record in records if record.expiry_year <= Q_DAY]
    eligible_records = [record for record in records if record.expiry_year > Q_DAY]
    excluded_ids = frozenset(record.record_id for record in excluded_records)
    eligible_ids = frozenset(record.record_id for record in eligible_records)

    if arm == "A1-class-only":
        # A1's tier key minus the expiry term: class rank, then record id.
        ordered = tuple(
            sorted(records, key=lambda record: (CLASS_RANK[record.retention_class], record.record_id))
        )
        return PolicySelection(
            ordered, all_ids, frozenset(), False,
            "P30 then P10 then P5 with record-id order inside each class (A1 without the expiry key)",
        )
    if arm == "FIFO-over-eligible":
        return PolicySelection(
            tuple(eligible_records), eligible_ids, excluded_ids, False,
            "A2 eligible set in ledger (FIFO) order, no tiering or within-set ordering",
        )
    if arm == "WSPT-over-eligible":
        ordered = tuple(
            sorted(
                eligible_records,
                key=lambda record: (-record.remaining_years, record.expires_at, record.record_id),
            )
        )
        return PolicySelection(
            ordered, eligible_ids, excluded_ids, False,
            "A2 eligible set ordered by descending continuous remaining retention (WSPT)",
        )
    raise ValueError(f"unknown counterfactual arm: {arm}")


def _simulate(records: list[SyntheticRecord], arm: str, seed: int, timing) -> dict[str, Any]:
    selection = _selection(records, arm)
    result = simulate_selection(
        records, selection=selection, arm=arm, q_day=Q_DAY, kms_qps=KMS_QPS,
        workers=WORKERS, io_bytes_per_second=IO_BYTES_PER_SECOND, timing=timing,
    )
    metrics = summarize(records, result)
    total_weight = sum(record.remaining_years for record in records)
    eligible_weight = sum(
        record.remaining_years for record in records if record.record_id in selection.eligible_ids
    )
    return {
        "arm": arm,
        "seed": seed,
        "n": len(records),
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "rotation": selection.rotation,
        "eligible_records": metrics["eligible_records"],
        "excluded_records": metrics["excluded_records"],
        "exclusion_rate": metrics["exclusion_rate"],
        "eligible_weight_share": eligible_weight / total_weight if total_weight else 0.0,
        "E_w_days": metrics["E_w_days"],
        "E_u_record_days": metrics["E_u_record_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "kms_operations": metrics["kms_operations"],
        "rewrite_bytes": metrics["rewrite_bytes"],
        "policy_definition": selection.definition,
    }


def _ci(values: list[float]) -> tuple[float, float, float, float]:
    mean = statistics.fmean(values)
    if len(values) < 2:
        return mean, 0.0, mean, mean
    half = Z95 * statistics.stdev(values) / math.sqrt(len(values))
    return mean, statistics.stdev(values), mean - half, mean + half


def run(out: Path) -> dict[str, Any]:
    commit, dirty = _git_snapshot()
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    rows: list[dict[str, Any]] = []
    for seed in SEEDS:
        records = generate_ledger(N_RECORDS, seed)
        for arm in CF_ARMS:
            rows.append(_simulate(records, arm, seed, timing))

    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in CF_ARMS}
    for row in rows:
        by_arm[row["arm"]].append(row)

    means = {arm: statistics.fmean(r["E_w_days"] for r in items) for arm, items in by_arm.items()}
    summary: dict[str, Any] = {}
    for arm in CF_ARMS:
        items = by_arm[arm]
        ew = [r["E_w_days"] for r in items]
        mean, stddev, low, high = _ci(ew)
        summary[arm] = {
            "definition": items[0]["policy_definition"],
            "five_seed_mean_E_w_days": mean,
            "stddev_E_w_days": stddev,
            "ci95_low": low,
            "ci95_high": high,
            "mean_eligible_records": statistics.fmean(r["eligible_records"] for r in items),
            "mean_exclusion_rate": statistics.fmean(r["exclusion_rate"] for r in items),
            "mean_eligible_weight_share": statistics.fmean(r["eligible_weight_share"] for r in items),
            "mean_makespan_days": statistics.fmean(r["makespan_days"] for r in items),
            "reduction_vs_A0": (means["A0"] - means[arm]) / means["A0"],
            "ratio_vs_A2": means[arm] / means["A2"],
            "A2_above_arm_pct": (means["A2"] / means[arm] - 1.0) * 100.0,
        }

    comparisons = {
        "A2_vs_FIFO_over_eligible_pct": (means["A2"] / means["FIFO-over-eligible"] - 1.0) * 100.0,
        "FIFO_over_eligible_vs_A2_pct": (means["FIFO-over-eligible"] / means["A2"] - 1.0) * 100.0,
        "A2_vs_WSPT_over_eligible_pct": (means["A2"] / means["WSPT-over-eligible"] - 1.0) * 100.0,
        "WSPT_over_eligible_vs_A2_pct": (means["WSPT-over-eligible"] / means["A2"] - 1.0) * 100.0,
        "A1_vs_A1_class_only_pct": (means["A1"] / means["A1-class-only"] - 1.0) * 100.0,
        "A1_class_only_vs_A1_pct": (means["A1-class-only"] / means["A1"] - 1.0) * 100.0,
    }

    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / "jnsm_v2_counterfactual.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    payload = {
        "run_id": f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-jnsm_v2_counterfactual",
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "jnsm_v2_counterfactual",
        "description": (
            "Counterfactual decomposition of the A2 expiry-exclusion benefit on the "
            "registered synthetic ledger: A1-class-only, FIFO-over-eligible and "
            "WSPT-over-eligible next to the registered A0, A1 and A2 anchors."
        ),
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
        },
        "params": {
            "n": N_RECORDS,
            "seeds": list(SEEDS),
            "q_day": Q_DAY,
            "kms_qps": KMS_QPS,
            "workers": WORKERS,
            "io_bytes_per_second": IO_BYTES_PER_SECOND,
            "arms": list(CF_ARMS),
        },
        "m1_source": {
            "path": "paper/artifacts/microbench.csv",
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
        },
        "summary": summary,
        "comparisons": comparisons,
        "artifacts": {
            "rows_csv": "paper/artifacts/jnsm_v2_counterfactual.csv",
            "rows_sha256": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
        },
    }
    json_path = out / "jnsm_v2_counterfactual.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    payload = run(args.out.resolve())
    for arm in CF_ARMS:
        item = payload["summary"][arm]
        print(f"{arm:22s} E_w={item['five_seed_mean_E_w_days']:.6e}  vs A0={item['reduction_vs_A0']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
