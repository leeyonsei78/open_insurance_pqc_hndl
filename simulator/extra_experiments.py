"""Additional pre-registered experiments E1 (workload scale-up) and E3 (extra baselines).

Both experiments are pre-registered in ``paper/artifacts/extra_prereg.json``.
They reuse the registered M2 ledger, scheduler and metric; only the workload
size (E1) or the ordering (E3) changes.

Usage:
    python -m simulator.extra_experiments e1 [--out paper/artifacts] [--jobs 3]
    python -m simulator.extra_experiments e3 [--out paper/artifacts]
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import random
import statistics
import subprocess
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ledger import SyntheticRecord, generate_ledger
from .metrics import summarize
from .policy import PolicySelection, select_continuous, select_records
from .scale_sensitivity import select_adaptive_fast
from .scheduler import load_m1_timing, simulate_selection

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
Q_DAY = 2033
KMS_QPS = 200
WORKERS = 1
IO_BYTES_PER_SECOND = 5_000_000
Z95 = 1.96

E1_PLAN = ((1_000_000, (42, 43, 44, 45, 46)), (10_000_000, (42, 43, 44)))
E1_ARMS = ("A0", "A1", "A2", "A3", "C1", "B1")
E1_PARALLEL_MAX_N = 1_000_000
E3_N = 10_000
E3_SEEDS = tuple(range(42, 72))
E3_DEK_ARMS = ("A0", "A1", "C1", "B1", "R", "L", "S")
E3_ROT_ARMS = ("R-rot", "L-rot", "S-rot", "C1-rot", "W-rot")
RANDOM_SEED_OFFSET = 1000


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


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    import csv

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _ci(values: list[float]) -> tuple[float, float, float, float]:
    mean = statistics.fmean(values)
    if len(values) < 2:
        return mean, 0.0, mean, mean
    stddev = statistics.stdev(values)
    half = Z95 * stddev / math.sqrt(len(values))
    return mean, stddev, mean - half, mean + half


def _all_records(records: list[SyntheticRecord], ordered, rotation: bool, definition: str) -> PolicySelection:
    return PolicySelection(
        tuple(ordered),
        frozenset(record.record_id for record in records),
        frozenset(),
        rotation,
        definition,
    )


def baseline_selection(records: list[SyntheticRecord], arm: str, seed: int) -> PolicySelection:
    """Orderings added for E3 (all records eligible, no exclusion)."""

    rotation = arm.endswith("-rot")
    base = arm[: -len("-rot")] if rotation else arm
    if base == "R":
        ordered = list(records)
        random.Random(seed + RANDOM_SEED_OFFSET).shuffle(ordered)
        definition = "seeded random permutation"
    elif base == "L":
        ordered = sorted(records, key=lambda r: (-r.payload_bytes, r.record_id))
        definition = "largest payload first"
    elif base == "S":
        ordered = sorted(records, key=lambda r: (r.payload_bytes, r.record_id))
        definition = "smallest payload first"
    elif base == "C1":
        ordered = list(select_continuous(records).ordered)
        definition = "descending continuous remaining retention"
    elif base == "W":
        typical = statistics.median(r.payload_bytes for r in records)
        ordered = sorted(
            records,
            key=lambda r: (-r.remaining_years / (1.0 + r.payload_bytes / typical), r.record_id),
        )
        definition = "risk per rewrite byte (remaining_years / (1 + payload/median))"
    else:
        raise ValueError(f"unknown baseline arm: {arm}")
    suffix = " with payload rotation" if rotation else " (DEK-only)"
    return _all_records(records, ordered, rotation, definition + suffix)


def _registered_selection(records: list[SyntheticRecord], arm: str) -> PolicySelection:
    if arm == "C1":
        return select_continuous(records)
    if arm == "A3":
        return select_adaptive_fast(records, Q_DAY)
    return select_records(records, arm, Q_DAY)


def _simulate(records, selection, arm, timing) -> dict[str, Any]:
    started = time.perf_counter()
    result = simulate_selection(
        records, selection=selection, arm=arm, q_day=Q_DAY, kms_qps=KMS_QPS,
        workers=WORKERS, io_bytes_per_second=IO_BYTES_PER_SECOND, timing=timing,
    )
    metrics = summarize(records, result)
    return {
        "arm": arm,
        "n": len(records),
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
        "rotation": selection.rotation,
        "eligible_records": metrics["eligible_records"],
        "exclusion_rate": metrics["exclusion_rate"],
        "E_w_days": metrics["E_w_days"],
        "E_u_record_days": metrics["E_u_record_days"],
        "p95_completion_day": metrics["p95_completion_day"],
        "makespan_days": metrics["makespan_days"],
        "rewrite_bytes": metrics["rewrite_bytes"],
        "kms_utilization_pct": metrics["kms_utilization_pct"],
        "io_utilization_pct": metrics["io_utilization_pct"],
        "wall_seconds": time.perf_counter() - started,
    }


def _e1_job(args: tuple[int, int]) -> list[dict[str, Any]]:
    n, seed = args
    timing = load_m1_timing(M1_CSV)
    records = generate_ledger(n, seed)
    rows = []
    for arm in E1_ARMS:
        row = _simulate(records, _registered_selection(records, arm), arm, timing)
        row["seed"] = seed
        rows.append(row)
        gc.collect()
    return rows


def _e3_job(seed: int) -> list[dict[str, Any]]:
    timing = load_m1_timing(M1_CSV)
    records = generate_ledger(E3_N, seed)
    rows = []
    for arm in E3_DEK_ARMS:
        if arm in ("R", "L", "S"):
            selection = baseline_selection(records, arm, seed)
        else:
            selection = _registered_selection(records, arm)
        row = _simulate(records, selection, arm, timing)
        row["seed"] = seed
        row["regime"] = "dek_only"
        rows.append(row)
    for arm in E3_ROT_ARMS:
        row = _simulate(records, baseline_selection(records, arm, seed), arm, timing)
        row["seed"] = seed
        row["regime"] = "rotation"
        rows.append(row)
    return rows


def _summaries(rows: list[dict[str, Any]], keys: tuple[str, ...], ci_label: str) -> list[dict[str, Any]]:
    grouped: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[tuple(row[k] for k in keys)].append(row)
    out = []
    for group_key, items in grouped.items():
        for metric in ("E_w_days", "makespan_days", "p95_completion_day"):
            mean, stddev, low, high = _ci([float(item[metric]) for item in items])
            entry = dict(zip(keys, group_key))
            entry.update(
                {
                    "metric": metric,
                    "n_repeats": len(items),
                    "mean": mean,
                    "stddev": stddev,
                    "ci95_low": low,
                    "ci95_high": high,
                    "ci_method": ci_label,
                }
            )
            out.append(entry)
    return out


def _finish(out: Path, name: str, run_rows, summary_rows, params, commit, dirty, started_at) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / f"{name}_runs.csv"
    summary_path = out / f"{name}_summary.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(summary_path, summary_rows)
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{name}"
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": name,
        "preregistration": "paper/artifacts/extra_prereg.json",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
        },
        "params": params,
        "m1_source": {
            "path": "paper/artifacts/microbench.csv",
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
        },
        "artifacts": {
            "runs": str(runs_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "summary": str(summary_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "runs_sha256": hashlib.sha256(runs_path.read_bytes()).hexdigest(),
            "summary_sha256": hashlib.sha256(summary_path.read_bytes()).hexdigest(),
        },
    }
    (out / f"{name}_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    manifest_path = out / "run_manifest.json"
    existing = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing.append(summary)
    manifest_path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return summary


def run_e1(out: Path, jobs: int, allow_dirty: bool = False) -> dict[str, Any]:
    commit, dirty = _git_snapshot()
    if dirty and not allow_dirty:
        raise RuntimeError("E1 requires a clean Git worktree")
    started_at = _utc_now()
    # Each (n, seed) job is checkpointed so that a crash (e.g. an out-of-memory
    # kill on a 10M-record ledger) does not lose finished jobs. A checkpoint is
    # reused only when it was written from the same Git commit.
    cache_dir = Path(tempfile.gettempdir()) / "extra_e1_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for n, seeds in E1_PLAN:
        # Large ledgers need ~7 GB each, so they run one at a time.
        workers = jobs if n <= E1_PARALLEL_MAX_N else 1
        pending = []
        for seed in seeds:
            cached = cache_dir / f"n{n}_s{seed}.json"
            if cached.exists():
                payload = json.loads(cached.read_text(encoding="utf-8"))
                if payload.get("git_commit") == commit:
                    rows.extend(payload["rows"])
                    continue
            pending.append((n, seed))
        with ProcessPoolExecutor(max_workers=max(1, workers)) as pool:
            for task, result in zip(pending, pool.map(_e1_job, pending)):
                (cache_dir / f"n{task[0]}_s{task[1]}.json").write_text(
                    json.dumps({"git_commit": commit, "rows": result}), encoding="utf-8"
                )
                rows.extend(result)
    rows.sort(key=lambda r: (r["n"], r["seed"], E1_ARMS.index(r["arm"])))
    for row in rows:
        row.pop("wall_seconds", None)
    summary_rows = _summaries(rows, ("n", "arm"), "normal approximation over synthetic seeds")
    params = {
        "plan": [{"n": n, "seeds": list(seeds)} for n, seeds in E1_PLAN],
        "arms": list(E1_ARMS),
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
    }
    return _finish(out, "extra_e1_scale", rows, summary_rows, params, commit, dirty, started_at)


def run_e3(out: Path, jobs: int, allow_dirty: bool = False) -> dict[str, Any]:
    commit, dirty = _git_snapshot()
    if dirty and not allow_dirty:
        raise RuntimeError("E3 requires a clean Git worktree")
    started_at = _utc_now()
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        for result in pool.map(_e3_job, E3_SEEDS):
            rows.extend(result)
    order = E3_DEK_ARMS + E3_ROT_ARMS
    rows.sort(key=lambda r: (r["seed"], order.index(r["arm"])))
    for row in rows:
        row.pop("wall_seconds", None)
    summary_rows = _summaries(rows, ("regime", "arm"), "normal approximation over 30 synthetic seeds")
    params = {
        "n": E3_N,
        "seeds": [E3_SEEDS[0], E3_SEEDS[-1]],
        "dek_only_arms": list(E3_DEK_ARMS),
        "rotation_arms": list(E3_ROT_ARMS),
        "random_seed_offset": RANDOM_SEED_OFFSET,
        "q_day": Q_DAY,
        "kms_qps": KMS_QPS,
        "workers": WORKERS,
        "io_bytes_per_second": IO_BYTES_PER_SECOND,
    }
    return _finish(out, "extra_e3_baselines", rows, summary_rows, params, commit, dirty, started_at)


def main() -> int:
    parser = argparse.ArgumentParser(description="Additional pre-registered E1/E3 simulator experiments")
    parser.add_argument("experiment", choices=("e1", "e3"))
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()
    runner = run_e1 if args.experiment == "e1" else run_e3
    summary = runner(args.out.resolve(), args.jobs, args.allow_dirty)
    print(json.dumps({"run_id": summary["run_id"], "artifacts": summary["artifacts"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
