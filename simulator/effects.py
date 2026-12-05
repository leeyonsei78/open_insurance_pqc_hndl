"""Paired effect estimates for the M2 robustness artifact."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import math
import platform
import statistics
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
DEFAULT_INPUT = ARTIFACTS / "m2_robustness_runs.csv"
DEFAULT_OUTPUT = ARTIFACTS / "m2_robustness_effects.csv"
Z95 = 1.96
COMPARISONS = (
    ("A1", "A0"),
    ("A2", "A1"),
    ("A3", "A1"),
    ("B1", "A0"),
)
METRICS = ("E_w_days", "p95_completion_day", "makespan_days")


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


def _paired_ci(values: list[float]) -> tuple[float, float, float, float]:
    mean = statistics.fmean(values)
    if len(values) < 2:
        return mean, 0.0, mean, mean
    stddev = statistics.stdev(values)
    half_width = Z95 * stddev / math.sqrt(len(values))
    return mean, stddev, mean - half_width, mean + half_width


def _read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    required = {"seed", "arm", *METRICS}
    if not rows or not required.issubset(rows[0]):
        missing = sorted(required.difference(rows[0] if rows else set()))
        raise ValueError(f"input artifact is missing columns: {missing}")
    return rows


def analyze_effects(
    input_path: Path = DEFAULT_INPUT,
    output_path: Path = DEFAULT_OUTPUT,
    comparisons: tuple[tuple[str, str], ...] = COMPARISONS,
) -> dict[str, Any]:
    """Write paired arm effects from a seed-level robustness CSV."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("effect analysis requires a clean Git worktree")
    input_path = input_path.resolve()
    output_path = output_path.resolve()
    rows = _read_rows(input_path)
    by_key = {(int(row["seed"]), row["arm"]): row for row in rows}
    seed_set = sorted({int(row["seed"]) for row in rows})
    output_rows: list[dict[str, Any]] = []
    for comparison, reference in comparisons:
        for metric in METRICS:
            differences: list[float] = []
            relative_reductions: list[float] = []
            for seed in seed_set:
                compared = by_key[(seed, comparison)]
                baseline = by_key[(seed, reference)]
                baseline_value = float(baseline[metric])
                compared_value = float(compared[metric])
                differences.append(compared_value - baseline_value)
                relative_reductions.append(
                    (baseline_value - compared_value) / baseline_value
                    if baseline_value
                    else 0.0
                )
            (
                mean_difference,
                stddev_difference,
                ci_low,
                ci_high,
            ) = _paired_ci(differences)
            (
                mean_reduction,
                stddev_reduction,
                reduction_ci_low,
                reduction_ci_high,
            ) = _paired_ci(relative_reductions)
            output_rows.append(
                {
                    "comparison": f"{comparison}_minus_{reference}",
                    "comparison_arm": comparison,
                    "reference_arm": reference,
                    "metric": metric,
                    "n_pairs": len(differences),
                    "mean_difference": mean_difference,
                    "stddev_difference": stddev_difference,
                    "ci95_low": ci_low,
                    "ci95_high": ci_high,
                    "mean_relative_reduction": mean_reduction,
                    "stddev_relative_reduction": stddev_reduction,
                    "relative_reduction_ci95_low": reduction_ci_low,
                    "relative_reduction_ci95_high": reduction_ci_high,
                    "ci_method": "normal approximation over paired seed differences",
                }
            )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(output_rows[0]))
        writer.writeheader()
        writer.writerows(output_rows)

    summary = {
        "run_id": (
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
            "-M2-paired-effects"
        ),
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "paired_seed_effect_analysis",
        "started_at": _utc_now(),
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
        },
        "params": {
            "source": str(input_path.relative_to(REPO_ROOT)),
            "seeds": seed_set,
            "comparisons": [list(item) for item in comparisons],
            "metrics": list(METRICS),
            "ci_z": Z95,
        },
        "source_sha256": hashlib.sha256(input_path.read_bytes()).hexdigest(),
        "artifact": str(output_path.relative_to(REPO_ROOT)),
    }
    json_path = output_path.with_suffix(".json")
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_path = output_path.parent / "run_manifest.json"
    existing = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing.append(
        {
            "run_id": summary["run_id"],
            "git_commit": commit,
            "dirty": dirty,
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
            "kyber_py": importlib.metadata.version("kyber-py"),
            "backend": "native",
            "host": summary["host"],
            "params": summary["params"],
            "started_at": summary["started_at"],
            "finished_at": summary["finished_at"],
            "artifacts": {
                "effects": str(output_path.relative_to(REPO_ROOT)),
                "summary_json": str(json_path.relative_to(REPO_ROOT)),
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
    parser = argparse.ArgumentParser(description="Analyze paired M2 seed effects")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--comparisons",
        default=",".join(f"{a}:{b}" for a, b in COMPARISONS),
        help="comma-separated comparison:reference pairs",
    )
    args = parser.parse_args()
    try:
        comparisons = tuple(
            tuple(item.split(":", maxsplit=1))
            for item in args.comparisons.split(",")
            if item
        )
        if any(len(pair) != 2 or not pair[0] or not pair[1] for pair in comparisons):
            raise ValueError
    except ValueError:
        parser.error("comparisons must use the form ARM:REFERENCE,...")
    print(
        json.dumps(
            analyze_effects(args.input, args.out, comparisons=comparisons),
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
