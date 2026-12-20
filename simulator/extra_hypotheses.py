"""Decide the pre-registered additional hypotheses H6-H9 from recorded artifacts.

Reads only files in ``paper/artifacts`` and writes
``paper/artifacts/extra_hypotheses.json``. A hypothesis whose artifact does
not exist yet is reported as ``pending``; no value is invented.

Usage:
    python -m simulator.extra_hypotheses
"""

from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
REF_SEEDS = {"42", "43", "44", "45", "46"}
REF_N = 10_000
A2_A0_REF = 0.1716
E1_RANKING = ("A3", "A2", "C1", "A1", "A0", "B1")


def _rows(name: str) -> list[dict[str, str]] | None:
    path = ARTIFACTS / name
    if not path.exists():
        return None
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _reference_ew() -> dict[str, float]:
    ref: dict[str, list[float]] = defaultdict(list)
    for row in _rows("m2_repeat_runs.csv") or []:
        if row["seed"] in REF_SEEDS and int(row["n"]) == REF_N:
            ref[row["arm"]].append(float(row["E_w_days"]))
    for row in _rows("m2_continuous_baseline_runs.csv") or []:
        if row["seed"] in REF_SEEDS and row["arm"] == "C1" and int(row["n"]) == REF_N:
            ref["C1"].append(float(row["E_w_days"]))
    return {arm: statistics.fmean(values) for arm, values in ref.items()}


def h6() -> dict[str, Any]:
    rows = _rows("extra_e1_scale_runs.csv")
    if rows is None:
        return {"status": "pending", "reason": "extra_e1_scale_runs.csv not present"}
    by: dict[int, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        by[int(row["n"])][row["arm"]].append(float(row["E_w_days"]))
    ref = _reference_ew()
    a2_ref = ref["A2"] / ref["A0"]
    out: dict[str, Any] = {"reference_n10000_five_seed_E_w_days": ref, "reference_A2_over_A0": a2_ref}
    a_ok = b_ok = c_ok = True
    per_n = {}
    for n in sorted(by):
        means = {arm: statistics.fmean(vals) for arm, vals in by[n].items()}
        ranking = sorted(means, key=means.get)
        ranking_ok = tuple(ranking) == E1_RANKING
        ratio = means["A2"] / means["A0"]
        scale = {arm: (means[arm] / ref[arm]) / (n / REF_N) for arm in means}
        per_n[str(n)] = {
            "seeds": len(by[n]["A0"]),
            "mean_E_w_days": means,
            "observed_ranking": ranking,
            "ranking_matches": ranking_ok,
            "A2_over_A0": ratio,
            "A2_over_A0_abs_diff_from_0.1716": abs(ratio - A2_A0_REF),
            "scale_factor_over_linear": scale,
            "max_abs_scale_deviation": max(abs(v - 1.0) for v in scale.values()),
        }
        a_ok &= ranking_ok
        b_ok &= abs(ratio - A2_A0_REF) <= 0.02
        c_ok &= all(abs(v - 1.0) <= 0.05 for v in scale.values())
    out["per_n"] = per_n
    out["decisions"] = {
        "H6a": "accepted" if a_ok else "rejected",
        "H6b": "accepted" if b_ok else "rejected",
        "H6c": "accepted" if c_ok else "rejected",
    }
    return out


def h7() -> dict[str, Any]:
    rows = _rows("extra_e3_baselines_summary.csv")
    if rows is None:
        return {"status": "pending", "reason": "extra_e3_baselines_summary.csv not present"}
    ew = {r["arm"]: float(r["mean"]) for r in rows if r["metric"] == "E_w_days"}
    ratios = {x: ew[x] / ew["A0"] for x in ("R", "L", "S")}
    rot = ("R-rot", "L-rot", "S-rot", "C1-rot", "W-rot")
    lowest_rot = min(rot, key=ew.get)
    return {
        "mean_E_w_days": ew,
        "dek_only_ratio_to_A0": ratios,
        "rotation_lowest": lowest_rot,
        "decisions": {
            "H7a": "accepted" if all(abs(v - 1.0) <= 0.05 for v in ratios.values()) else "rejected",
            "H7b": "accepted" if all(ew[x] > ew["A1"] for x in ("R", "L", "S")) else "rejected",
            "H7c": "accepted" if ew["S-rot"] < ew["R-rot"] < ew["L-rot"] else "rejected",
            "H7d": "accepted" if lowest_rot == "W-rot" else "rejected",
        },
        "note": "H7d was registered as exploratory.",
    }


def h8() -> dict[str, Any]:
    cells = _rows("extra_e2_netemu_cells.csv")
    runs = _rows("extra_e2_netemu_runs.csv")
    if cells is None or runs is None:
        return {"status": "pending", "reason": "extra_e2_netemu_cells.csv or _runs.csv not present"}
    # H8a is checked for every arm in the RTT=5 ms, workers>=16 cells.
    a_rows = [r for r in runs if float(r["rtt_ms"]) == 5 and int(r["workers"]) >= 16]
    a_ok = bool(a_rows) and all(
        abs(float(r["reencrypt_goodput_per_s"]) / float(r["kms_qps_limit"]) - 1.0) <= 0.10
        and int(r["throttled_429"]) >= 1
        for r in a_rows
    )
    reductions = [float(r["A2_reduction_vs_A0"]) for r in cells]
    b1_ratios = [float(r["B1_over_A0"]) for r in cells]
    return {
        "H8a_rows": [
            {
                "arm": r["arm"],
                "workers": int(r["workers"]),
                "goodput_per_s": float(r["reencrypt_goodput_per_s"]),
                "throttled_429": int(r["throttled_429"]),
            }
            for r in a_rows
        ],
        "A2_reduction_range": [min(reductions), max(reductions)],
        "B1_over_A0_range": [min(b1_ratios), max(b1_ratios)],
        "decisions": {
            "H8a": "accepted" if a_ok else "rejected",
            "H8b": "accepted" if all(v >= 0.70 for v in reductions) else "rejected",
            "H8c": "accepted" if all(v > 1.0 for v in b1_ratios) else "rejected",
        },
    }


def h9() -> dict[str, Any]:
    rows = _rows("extra_e4_aws_cells.csv")
    if rows is None:
        return {"status": "pending", "reason": "E4 is run by the author on AWS; extra_e4_aws_cells.csv not present"}
    by = {(int(r["workers"]), r["arm"]): r for r in rows}
    w1 = by[(1, "A0")]
    p50 = float(w1["latency_p50_ms"])
    t1 = float(w1["throughput_per_s"])
    scaling = {w: float(by[(w, "A0")]["throughput_per_s"]) / (w * t1) for w in (4, 16)}
    a0 = [r for r in rows if r["arm"] == "A0"]
    return {
        "workers1_p50_ms": p50,
        "baseline_p50_ms": 525.727,
        "throughput_scaling_efficiency": scaling,
        "decisions": {
            "H9a": "accepted" if abs(p50 / 525.727 - 1.0) <= 0.25 else "rejected",
            "H9b": "accepted" if all(v >= 0.6 for v in scaling.values()) else "rejected",
            "H9c": "accepted"
            if all(float(r["A2_reduction_vs_A0"]) >= 0.70 and float(r["B1_over_A0"]) > 1.0 for r in a0)
            else "rejected",
        },
    }


def main() -> int:
    result = {
        "preregistration": "paper/artifacts/extra_prereg.json",
        "rule": "decisions are computed from artifacts only; rejected hypotheses are reported",
        "H6": h6(),
        "H7": h7(),
        "H8": h8(),
        "H9": h9(),
    }
    path = ARTIFACTS / "extra_hypotheses.json"
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    for key in ("H6", "H7", "H8", "H9"):
        print(key, result[key].get("decisions", result[key].get("status")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
