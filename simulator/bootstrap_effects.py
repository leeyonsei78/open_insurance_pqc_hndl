"""Paired percentile-bootstrap intervals for M2 seed effects."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import platform
import random
import statistics
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
ROBUSTNESS_INPUT = ARTIFACTS / "m2_robustness_runs.csv"
CONTINUOUS_INPUT = ARTIFACTS / "m2_continuous_baseline_runs.csv"
OUTPUT = ARTIFACTS / "m2_bootstrap_effects.csv"
COMPARISONS = (
    ("A1", "A0"),
    ("A2", "A1"),
    ("A3", "A1"),
    ("B1", "A0"),
)
CONTINUOUS_COMPARISONS = (("C1", "A1"),)
METRICS = ("E_w_days", "p95_completion_day", "makespan_days")
BOOTSTRAP_REPLICATES = 10_000
BOOTSTRAP_SEED = 20261205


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


def _read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    required = {"seed", "arm", *METRICS}
    if not rows or not required.issubset(rows[0]):
        missing = sorted(required.difference(rows[0] if rows else set()))
        raise ValueError(f"input artifact is missing columns: {missing}")
    return rows


def _percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _bootstrap_mean(
    values: list[float],
    *,
    rng: random.Random,
    replicates: int,
) -> tuple[float, float, float]:
    if not values:
        raise ValueError("bootstrap requires at least one paired value")
    point = statistics.fmean(values)
    bootstrap_means: list[float] = []
    indices = range(len(values))
    for _ in range(replicates):
        sample = [values[index] for index in rng.choices(indices, k=len(values))]
        bootstrap_means.append(statistics.fmean(sample))
    return (
        point,
        _percentile(bootstrap_means, 0.025),
        _percentile(bootstrap_means, 0.975),
    )


def _analyze_source(
    rows: list[dict[str, str]],
    *,
    source: str,
    comparisons: tuple[tuple[str, str], ...],
    rng: random.Random,
) -> list[dict[str, Any]]:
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
                compared_value = float(compared[metric])
                baseline_value = float(baseline[metric])
                differences.append(compared_value - baseline_value)
                relative_reductions.append(
                    (baseline_value - compared_value) / baseline_value
                    if baseline_value
                    else 0.0
                )
            (
                mean_difference,
                difference_ci_low,
                difference_ci_high,
            ) = _bootstrap_mean(
                differences,
                rng=rng,
                replicates=BOOTSTRAP_REPLICATES,
            )
            (
                mean_reduction,
                reduction_ci_low,
                reduction_ci_high,
            ) = _bootstrap_mean(
                relative_reductions,
                rng=rng,
                replicates=BOOTSTRAP_REPLICATES,
            )
            output_rows.append(
                {
                    "source": source,
                    "comparison": f"{comparison}_minus_{reference}",
                    "comparison_arm": comparison,
                    "reference_arm": reference,
                    "metric": metric,
                    "n_pairs": len(differences),
                    "bootstrap_replicates": BOOTSTRAP_REPLICATES,
                    "bootstrap_seed": BOOTSTRAP_SEED,
                    "mean_difference": mean_difference,
                    "difference_ci95_low": difference_ci_low,
                    "difference_ci95_high": difference_ci_high,
                    "mean_relative_reduction": mean_reduction,
                    "relative_reduction_ci95_low": reduction_ci_low,
                    "relative_reduction_ci95_high": reduction_ci_high,
                    "ci_method": "paired percentile bootstrap over synthetic seed pairs",
                }
            )
    return output_rows


def run_bootstrap(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Generate paired bootstrap intervals for both M2 robustness datasets."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("bootstrap analysis requires a clean Git worktree")
    out = out.resolve()
    started_at = _utc_now()
    rng = random.Random(BOOTSTRAP_SEED)
    datasets = (
        ("m2_robustness", ROBUSTNESS_INPUT, COMPARISONS),
        ("m2_continuous_baseline", CONTINUOUS_INPUT, CONTINUOUS_COMPARISONS),
    )
    output_rows: list[dict[str, Any]] = []
    source_metadata: list[dict[str, Any]] = []
    for source, input_path, comparisons in datasets:
        input_path = input_path.resolve()
        rows = _read_rows(input_path)
        output_rows.extend(
            _analyze_source(rows, source=source, comparisons=comparisons, rng=rng)
        )
        source_metadata.append(
            {
                "source": source,
                "path": str(input_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "sha256": hashlib.sha256(input_path.read_bytes()).hexdigest(),
                "seeds": sorted({int(row["seed"]) for row in rows}),
                "comparisons": [list(item) for item in comparisons],
            }
        )

    out.mkdir(parents=True, exist_ok=True)
    output_path = out / OUTPUT.name
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=list(output_rows[0]), lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(output_rows)

    finished_at = _utc_now()
    summary = {
        "run_id": (
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
            "-M2-paired-bootstrap"
        ),
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "paired_seed_percentile_bootstrap",
        "started_at": started_at,
        "finished_at": finished_at,
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
        },
        "params": {
            "bootstrap_replicates": BOOTSTRAP_REPLICATES,
            "bootstrap_seed": BOOTSTRAP_SEED,
            "metrics": list(METRICS),
            "ci_method": "paired percentile bootstrap over synthetic seed pairs",
            "interpretation": (
                "robustness interval for deterministic model replications; "
                "not a production-population significance test"
            ),
        },
        "sources": source_metadata,
        "artifact": str(output_path.relative_to(REPO_ROOT)).replace("\\", "/"),
    }
    json_path = out / "m2_bootstrap_effects.json"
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
            "run_id": summary["run_id"],
            "git_commit": commit,
            "dirty": dirty,
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
            "kyber_py": importlib.metadata.version("kyber-py"),
            "backend": "native",
            "host": summary["host"],
            "params": summary["params"],
            "started_at": started_at,
            "finished_at": finished_at,
            "artifacts": {
                "effects": str(output_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "summary_json": str(json_path.relative_to(REPO_ROOT)).replace(
                    "\\", "/"
                ),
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
        description="Generate paired percentile-bootstrap M2 effects"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    print(json.dumps(run_bootstrap(args.out), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
