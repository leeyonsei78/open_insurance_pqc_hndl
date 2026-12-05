"""M2 runner: synthetic ledger, exposure sweep, bottleneck sweep and SVG."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ledger import ledger_sha256, generate_ledger, write_jsonl
from .metrics import summarize
from .policy import ARMS, ARM_DEFINITIONS
from .scheduler import load_m1_timing, simulate

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
M1_CSV = ARTIFACTS / "microbench.csv"
DEFAULT_QPS = (50, 200, 1000)
DEFAULT_WORKERS = (1, 4)
DEFAULT_Q_DAYS = (2030, 2033, 2035, 2040)
DEFAULT_IO_BYTES_PER_SECOND = 5_000_000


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
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else []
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


def _svg(exposure_rows: list[dict[str, Any]], path: Path) -> None:
    width, height = 900, 540
    left, top, plot_width, plot_height = 90, 55, 740, 385
    q_days = sorted({int(row["q_day"]) for row in exposure_rows})
    arms = list(ARMS)
    values = {
        (row["arm"], int(row["q_day"])): float(row["E_w_days"])
        for row in exposure_rows
        if int(row["kms_qps"]) == 200 and int(row["workers"]) == 1
    }
    maximum = max(values.values()) if values else 1.0
    colors = {
        "A0": "#64748b",
        "A1": "#2563eb",
        "A2": "#16a34a",
        "A3": "#c2410c",
        "B1": "#9333ea",
    }
    elements = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="90" y="28" font-family="Segoe UI,Arial" font-size="20" font-weight="600">'
        "M2 retention-weighted exposure by Q-day</text>",
        f'<text x="90" y="{height - 18}" font-family="Segoe UI,Arial" font-size="13">'
        "Q-day scenario (year); KMS=200 QPS, workers=1; generated from M2 CSV</text>",
        f'<line x1="{left}" y1="{top + plot_height}" x2="{left + plot_width}" '
        f'y2="{top + plot_height}" stroke="#334155"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_height}" stroke="#334155"/>',
        '<text x="10" y="270" transform="rotate(-90 10 270)" '
        'font-family="Segoe UI,Arial" font-size="13">E_w (days)</text>',
    ]
    for index, q_day in enumerate(q_days):
        x = left + plot_width * index / max(1, len(q_days) - 1)
        elements.append(
            f'<line x1="{x:.2f}" y1="{top + plot_height}" x2="{x:.2f}" '
            f'y2="{top + plot_height + 6}" stroke="#334155"/>'
        )
        elements.append(
            f'<text x="{x:.2f}" y="{top + plot_height + 24}" text-anchor="middle" '
            f'font-family="Segoe UI,Arial" font-size="12">{q_day}</text>'
        )
    for tick in range(0, 6):
        y = top + plot_height - plot_height * tick / 5
        value = maximum * tick / 5
        elements.append(
            f'<line x1="{left - 5}" y1="{y:.2f}" x2="{left}" y2="{y:.2f}" stroke="#334155"/>'
        )
        elements.append(
            f'<text x="{left - 10}" y="{y + 4:.2f}" text-anchor="end" '
            f'font-family="Segoe UI,Arial" font-size="11">{value:.1f}</text>'
        )
    for arm in arms:
        points = []
        for index, q_day in enumerate(q_days):
            x = left + plot_width * index / max(1, len(q_days) - 1)
            y = (
                top
                + plot_height
                - plot_height * values.get((arm, q_day), 0.0) / maximum
            )
            points.append(f"{x:.2f},{y:.2f}")
        elements.append(
            f'<polyline points="{" ".join(points)}" fill="none" stroke="{colors[arm]}" '
            'stroke-width="3"/>'
        )
        for index, q_day in enumerate(q_days):
            x = left + plot_width * index / max(1, len(q_days) - 1)
            y = (
                top
                + plot_height
                - plot_height * values.get((arm, q_day), 0.0) / maximum
            )
            elements.append(
                f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4" fill="{colors[arm]}"/>'
            )
    for index, arm in enumerate(arms):
        x = 610 + (index % 2) * 110
        y = 85 + (index // 2) * 25
        elements.extend(
            [
                f'<line x1="{x}" y1="{y}" x2="{x + 22}" y2="{y}" stroke="{colors[arm]}" stroke-width="3"/>',
                f'<text x="{x + 28}" y="{y + 4}" font-family="Segoe UI,Arial" '
                f'font-size="12">{arm}</text>',
            ]
        )
    elements.append("</svg>\n")
    path.write_text("\n".join(elements), encoding="utf-8", newline="\n")


def _run_sweep(
    records: list[Any],
    timing: Any,
    arms: tuple[str, ...],
    q_days: tuple[int, ...],
    qps_values: tuple[int, ...],
    worker_values: tuple[int, ...],
    io_bytes_per_second: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    exposure_rows: list[dict[str, Any]] = []
    bottleneck_rows: list[dict[str, Any]] = []
    for arm in arms:
        for q_day in q_days:
            for kms_qps in qps_values:
                for workers in worker_values:
                    result = simulate(
                        records,
                        arm=arm,
                        q_day=q_day,
                        kms_qps=kms_qps,
                        workers=workers,
                        io_bytes_per_second=io_bytes_per_second,
                        timing=timing,
                    )
                    metrics = summarize(records, result)
                    exposure_rows.append(
                        {
                            "measurement_type": "simulation",
                            "arm": arm,
                            "backend": metrics["backend"],
                            "scheme": metrics["scheme"],
                            "q_day": q_day,
                            "kms_qps": kms_qps,
                            "workers": workers,
                            "n": metrics["n"],
                            "eligible_records": metrics["eligible_records"],
                            "excluded_records": metrics["excluded_records"],
                            "exclusion_rate": metrics["exclusion_rate"],
                            "E_u_record_days": metrics["E_u_record_days"],
                            "E_w_days": metrics["E_w_days"],
                            "p95_completion_day": metrics["p95_completion_day"],
                            "p95_eligible_completion_day": metrics[
                                "p95_eligible_completion_day"
                            ],
                            "makespan_days": metrics["makespan_days"],
                            "ew_over_makespan": metrics["ew_over_makespan"],
                        }
                    )
                    bottleneck_rows.append(
                        {
                            "measurement_type": "simulation",
                            "arm": arm,
                            "backend": metrics["backend"],
                            "scheme": metrics["scheme"],
                            "q_day": q_day,
                            "kms_qps": kms_qps,
                            "workers": workers,
                            "n": metrics["n"],
                            "kms_operations": metrics["kms_operations"],
                            "rewrite_bytes": metrics["rewrite_bytes"],
                            "payload_bytes_rewritten": metrics[
                                "payload_bytes_rewritten"
                            ],
                            "makespan_days": metrics["makespan_days"],
                            "kms_wait_p95_ms": metrics["kms_wait_p95_ms"],
                            "util_K_pct": metrics["kms_utilization_pct"],
                            "util_CPU_pct": metrics["cpu_utilization_pct"],
                            "util_IO_pct": metrics["io_utilization_pct"],
                        }
                    )
    return exposure_rows, bottleneck_rows


def run_m2(
    *,
    out: Path = ARTIFACTS,
    n: int = 10_000,
    seed: int = 42,
    scheme: str = "ml-kem-768-native",
    arm: str = "all",
    kms_qps: int = 200,
    workers: int = 1,
    q_day: int = 2033,
    io_bytes_per_second: int = DEFAULT_IO_BYTES_PER_SECOND,
) -> dict[str, Any]:
    """Run the complete M2 sweep from a clean worktree."""

    del scheme  # M2 uses the measured M1 native ML-KEM path by design.
    if n != 10_000 or seed != 42:
        raise ValueError("M2 completion artifacts require n=10000 and seed=42")
    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("M2 measurements require a clean Git worktree")
    if arm == "all":
        arms = ARMS
    elif arm in ARMS:
        arms = (arm,)
    else:
        raise ValueError(f"unknown arm: {arm}")
    if (
        kms_qps not in DEFAULT_QPS
        or workers not in DEFAULT_WORKERS
        or q_day not in DEFAULT_Q_DAYS
    ):
        raise ValueError(
            "M2 completion parameters must use the registered sweep levels"
        )
    out = out.resolve()
    records = generate_ledger(n=n, seed=seed)
    timing = load_m1_timing(M1_CSV)
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-M2-n{n}-seed{seed}"
    )
    raw_dir = REPO_ROOT / "simulator" / "runs" / run_id
    write_jsonl(raw_dir / "ledger.jsonl", records)
    exposure_rows, bottleneck_rows = _run_sweep(
        records,
        timing,
        arms,
        DEFAULT_Q_DAYS,
        DEFAULT_QPS,
        DEFAULT_WORKERS,
        io_bytes_per_second,
    )
    out.mkdir(parents=True, exist_ok=True)
    exposure_path = out / "m2_exposure.csv"
    bottleneck_path = out / "m2_bottleneck.csv"
    sensitivity_path = out / "m2_qday_sensitivity.csv"
    _write_csv(exposure_path, exposure_rows)
    _write_csv(bottleneck_path, bottleneck_rows)
    sensitivity_rows = [
        row
        for row in exposure_rows
        if int(row["kms_qps"]) == kms_qps and int(row["workers"]) == workers
    ]
    _write_csv(sensitivity_path, sensitivity_rows)
    _svg(exposure_rows, out / "fig_exposure.svg")
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "started_at": started_at,
        "finished_at": _utc_now(),
        "python": platform.python_version(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n": n,
            "seed": seed,
            "scheme": "ml-kem-768-native",
            "arm_cli": arm,
            "kms_qps_cli": kms_qps,
            "workers_cli": workers,
            "q_day_cli": q_day,
            "kms_qps_sweep": list(DEFAULT_QPS),
            "workers_sweep": list(DEFAULT_WORKERS),
            "q_day_sweep": list(DEFAULT_Q_DAYS),
            "io_bytes_per_second": io_bytes_per_second,
            "io_parameter_status": "assumed model parameter",
        },
        "arm_definitions": ARM_DEFINITIONS,
        "ledger": {
            "synthetic_only": True,
            "sha256": ledger_sha256(records),
            "raw_run_dir": str(raw_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
        "m1_source": {
            "path": str(M1_CSV.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sha256": hashlib.sha256(M1_CSV.read_bytes()).hexdigest(),
            "wrap_p50_us": timing.wrap_us,
            "unwrap_p50_us": timing.unwrap_us,
            "rewrap_p50_us_used": timing.rewrap_us,
            "timing_source": timing.source,
            "wrapped_dek_bytes": timing.wrapped_dek_bytes,
        },
        "cross_checks": {
            "a0_ew_over_makespan_at_q2033_k200_w1": next(
                row["ew_over_makespan"]
                for row in exposure_rows
                if row["arm"] == "A0"
                and row["q_day"] == 2033
                and row["kms_qps"] == 200
                and row["workers"] == 1
            ),
            "a1_ew_less_than_a0_at_q2033_k200_w1": next(
                row["E_w_days"]
                for row in exposure_rows
                if row["arm"] == "A1"
                and row["q_day"] == 2033
                and row["kms_qps"] == 200
                and row["workers"] == 1
            )
            < next(
                row["E_w_days"]
                for row in exposure_rows
                if row["arm"] == "A0"
                and row["q_day"] == 2033
                and row["kms_qps"] == 200
                and row["workers"] == 1
            ),
        },
        "artifacts": {
            "exposure": str(exposure_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "bottleneck": str(bottleneck_path.relative_to(REPO_ROOT)).replace(
                "\\", "/"
            ),
            "qday_sensitivity": str(sensitivity_path.relative_to(REPO_ROOT)).replace(
                "\\", "/"
            ),
            "figure": str((out / "fig_exposure.svg").relative_to(REPO_ROOT)).replace(
                "\\", "/"
            ),
        },
    }
    (out / "m2_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    write_jsonl(
        raw_dir / "completion.jsonl",
        (
            # A raw, synthetic-only completion view; no key material is present.
            type("_Record", (), {"to_dict": lambda self, row=row: row})()
            for row in sensitivity_rows
        ),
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
            "artifacts": summary["artifacts"],
            "ledger_sha256": summary["ledger"]["sha256"],
        },
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the M2 migration simulation")
    parser.add_argument("--scheme", default="ml-kem-768-native")
    parser.add_argument("--arm", default="all", choices=("all", *ARMS))
    parser.add_argument("--n", type=int, default=10_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--kms-qps", type=int, default=200)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--q-day", type=int, default=2033)
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    summary = run_m2(
        out=args.out,
        n=args.n,
        seed=args.seed,
        scheme=args.scheme,
        arm=args.arm,
        kms_qps=args.kms_qps,
        workers=args.workers,
        q_day=args.q_day,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
