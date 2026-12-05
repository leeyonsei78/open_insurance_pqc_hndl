"""Derive the pre-registered H1-H5 decisions from committed artifacts."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"


def _csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _one(rows: list[dict[str, str]], **criteria: object) -> dict[str, str]:
    for row in rows:
        if all(str(row[key]) == str(value) for key, value in criteria.items()):
            return row
    raise ValueError(f"no row matched {criteria}")


def derive(artifacts: Path = ARTIFACTS) -> dict[str, Any]:
    exposure = _csv(artifacts / "m2_exposure.csv")
    bottleneck = _csv(artifacts / "m2_bottleneck.csv")
    sizes = _csv(artifacts / "size_table.csv")
    latency = _csv(artifacts / "microbench.csv")
    gas = _csv(artifacts / "gas_table.csv")

    a0 = _one(exposure, arm="A0", q_day=2033, kms_qps=200, workers=1)
    a1 = _one(exposure, arm="A1", q_day=2033, kms_qps=200, workers=1)
    a2 = _one(exposure, arm="A2", q_day=2033, kms_qps=200, workers=1)
    a0_bottleneck = _one(bottleneck, arm="A0", q_day=2033, kms_qps=200, workers=1)
    n = int(a0["n"])
    kms_qps = int(a0["kms_qps"])
    wrapped_bytes = int(_one(sizes, suite="ml-kem-768-native")["wrapped_dek_bytes"])
    expected_rewrite = n * wrapped_bytes
    actual_rewrite = int(a0_bottleneck["rewrite_bytes"])
    actual_makespan_seconds = float(a0["makespan_days"]) * 86400.0
    theoretical_makespan_seconds = 2 * n / kms_qps

    gas_values = {
        operation: [
            int(row["gas_used"]) for row in gas if row["operation"] == operation
        ]
        for operation in ("register", "recordMigration", "shredPolicy")
    }
    register_mean = sum(gas_values["register"]) / len(gas_values["register"])
    register_spread = (
        max(gas_values["register"]) - min(gas_values["register"])
    ) / register_mean
    shred_max = max(gas_values["shredPolicy"])
    hybrid_size = int(
        _one(sizes, suite="hybrid-x25519-ml-kem-768")["wrapped_dek_bytes"]
    )
    rsa_size = int(_one(sizes, suite="rsa-3072-oaep")["wrapped_dek_bytes"])
    hybrid_rewrap = float(
        _one(
            latency,
            suite="hybrid-x25519-ml-kem-768",
            operation="rewrap",
        )["p50_us"]
    )
    rsa_rewrap = float(
        _one(latency, suite="rsa-3072-oaep", operation="rewrap")["p50_us"]
    )

    h1_rewrite_ratio = actual_rewrite / expected_rewrite
    h1_makespan_ratio = actual_makespan_seconds / theoretical_makespan_seconds
    h2_reduction = 1.0 - float(a1["E_w_days"]) / float(a0["E_w_days"])
    h3_reduction = 1.0 - float(a2["E_w_days"]) / float(a1["E_w_days"])
    h4_shred_le_register = shred_max <= min(gas_values["register"])
    h5_storage_ratio = hybrid_size / rsa_size
    h5_cpu_ratio = hybrid_rewrap / rsa_rewrap
    return {
        "generated_from": {
            "m2_exposure": "paper/artifacts/m2_exposure.csv",
            "m2_bottleneck": "paper/artifacts/m2_bottleneck.csv",
            "m1_sizes": "paper/artifacts/size_table.csv",
            "m1_latency": "paper/artifacts/microbench.csv",
            "m3_gas": "paper/artifacts/gas_table.csv",
        },
        "decisions": [
            {
                "id": "H1",
                "statement": "DEK-only rewrapping removes the storage rewrite bottleneck",
                "accepted": abs(h1_rewrite_ratio - 1.0) <= 0.10
                and h1_makespan_ratio <= 1.20,
                "observed": {
                    "rewrite_ratio_to_N_times_wrapped_dek": h1_rewrite_ratio,
                    "makespan_ratio_to_2N_over_K": h1_makespan_ratio,
                },
                "criterion": "rewrite ±10%; makespan <= 1.20 × 2N/K",
            },
            {
                "id": "H2",
                "statement": "A1 tier ordering reduces retention-weighted exposure",
                "accepted": h2_reduction >= 0.25,
                "observed": {"relative_E_w_reduction": h2_reduction},
                "criterion": "A0-relative E_w reduction >= 25%",
            },
            {
                "id": "H3",
                "statement": "A2 expiry exclusion provides additional savings",
                "accepted": h3_reduction >= 0.20,
                "observed": {
                    "relative_E_w_reduction_from_A1": h3_reduction,
                    "A2_exclusion_rate": float(a2["exclusion_rate"]),
                },
                "criterion": "A1-relative E_w reduction >= 20%; exclusion is reported",
            },
            {
                "id": "H4",
                "statement": "On-chain shredding is O(1) and cheaper than registration",
                "accepted": register_spread <= 0.05 and h4_shred_le_register,
                "observed": {
                    "register_gas_spread": register_spread,
                    "max_shred_gas": shred_max,
                    "min_register_gas": min(gas_values["register"]),
                },
                "criterion": "register spread <= 5%; shred <= register",
            },
            {
                "id": "H5",
                "statement": "Hybrid storage and native CPU cost remain within the pre-registered bound",
                "accepted": h5_storage_ratio <= 4.0 and h5_cpu_ratio <= 2.0,
                "observed": {
                    "hybrid_to_rsa3072_wrapped_size_ratio": h5_storage_ratio,
                    "hybrid_to_rsa3072_rewrap_p50_ratio": h5_cpu_ratio,
                },
                "criterion": "storage <= 4×; native rewrap p50 <= 2×",
            },
        ],
        "note": (
            "These are artifact-derived hypothesis decisions, not new measurements. "
            "Native and pure-Python latency backends are not compared in the decisions."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Derive H1-H5 from M1-M3 artifacts")
    parser.add_argument("--out", type=Path, default=ARTIFACTS / "hypotheses.json")
    args = parser.parse_args()
    result = derive(ARTIFACTS)
    args.out.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
