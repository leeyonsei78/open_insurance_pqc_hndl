from __future__ import annotations

import math

from simulator.arm_factorization import select_factorization
from simulator.ledger import (
    WorkloadSpec,
    generate_ledger,
    generate_workload,
    generate_workload_from_spec,
    ledger_sha256,
)
from simulator.metrics import summarize
from simulator.policy import select_continuous, select_records
from simulator.repeat import _effective_ew
from simulator.scheduler import M1Timing, simulate, simulate_selection
from simulator.exact_oracle import exact_oracle
from simulator.bootstrap_effects import _bootstrap_mean
from simulator.scale_sensitivity import select_adaptive_fast


def test_synthetic_ledger_is_deterministic_and_class_balanced() -> None:
    first = generate_ledger(10_000, 42)
    second = generate_ledger(10_000, 42)
    assert first == second
    assert ledger_sha256(first) == ledger_sha256(second)
    assert {item.retention_class for item in first} == {"P5", "P10", "P30"}
    assert all(item.payload_bytes >= 1024 for item in first)


def test_workload_profiles_are_deterministic_and_independent() -> None:
    baseline = generate_ledger(1000, 42)
    assert generate_workload(1000, 42, "default_reference") == baseline
    short = generate_workload(1000, 42, "short_retention_heavy")
    long = generate_workload(1000, 42, "long_retention_heavy")
    payload_heavy = generate_workload(1000, 42, "payload_heavy")
    recent = generate_workload(1000, 42, "recent_records")
    assert short == generate_workload(1000, 42, "short_retention_heavy")
    assert sum(item.retention_class == "P5" for item in short) > sum(
        item.retention_class == "P5" for item in baseline
    )
    assert sum(item.retention_class == "P30" for item in long) > sum(
        item.retention_class == "P30" for item in baseline
    )
    assert sum(item.payload_bytes for item in payload_heavy) / len(payload_heavy) > sum(
        item.payload_bytes for item in baseline
    ) / len(baseline)
    assert max(item.expires_at for item in recent) != max(
        item.expires_at for item in baseline
    )


def test_policy_exclusion_and_adaptive_rotation() -> None:
    records = generate_ledger(1000, 42)
    a1 = select_records(records, "A1", 2033)
    a2 = select_records(records, "A2", 2033)
    a3 = select_records(records, "A3", 2033)
    assert len(a2.excluded_ids) > 0
    assert len(a2.eligible_ids) < len(a1.eligible_ids)
    assert a3.rotation is True
    assert a3.eligible_ids == a2.eligible_ids
    b1 = select_records(records, "B1", 2033)
    assert b1.rotation is False
    assert b1.ordered[0].expires_at <= b1.ordered[-1].expires_at


def test_scheduler_metrics_keep_excluded_records_at_zero_exposure() -> None:
    records = generate_ledger(1000, 42)
    result = simulate(
        records,
        arm="A2",
        q_day=2033,
        kms_qps=200,
        workers=1,
        io_bytes_per_second=5_000_000,
        timing=M1Timing(39.0, 55.0, 92.8, 1148, "test"),
    )
    metrics = summarize(records, result)
    assert metrics["excluded_records"] > 0
    assert metrics["E_u_record_days"] > 0
    assert metrics["rewrite_bytes"] == metrics["kms_operations"] // 2 * 1148
    assert math.isclose(_effective_ew(records, result, 0.0), metrics["E_w_days"])
    assert _effective_ew(records, result, 1.0) >= metrics["E_w_days"]


def test_continuous_priority_baseline_is_deterministic() -> None:
    records = generate_ledger(1000, 42)
    selection = select_continuous(records)
    remaining = [record.remaining_years for record in selection.ordered]
    assert remaining == sorted(remaining, reverse=True)
    result = simulate_selection(
        records,
        selection=selection,
        arm="C1",
        q_day=2033,
        kms_qps=200,
        workers=1,
        io_bytes_per_second=5_000_000,
        timing=M1Timing(39.0, 55.0, 92.8, 1148, "test"),
    )
    assert result.policy_definition.startswith("continuous remaining-retention")


def test_exact_oracle_dominates_registered_order_for_small_n() -> None:
    records = generate_ledger(5, 42)
    timing = M1Timing(39.0, 55.0, 92.8, 1148, "test")
    oracle = exact_oracle(records, arm="A1", timing=timing)
    assert oracle["permutations"] == 120
    assert (
        float(oracle["oracle_E_w_days"]) <= float(oracle["baseline_E_w_days"]) + 1e-12
    )
    assert int(oracle["baseline_rank"]) >= 1


def test_paired_bootstrap_is_deterministic_and_contains_point_estimate() -> None:
    import random

    values = [-3.0, -2.0, -1.0, -4.0]
    point, low, high = _bootstrap_mean(
        values,
        rng=random.Random(20261205),
        replicates=500,
    )
    assert point == sum(values) / len(values)
    assert low <= point <= high


def test_fast_a3_order_matches_registered_order() -> None:
    records = generate_ledger(1000, 42)
    regular = select_records(records, "A3", 2033)
    fast = select_adaptive_fast(records, 2033)
    assert [record.record_id for record in regular.ordered] == [
        record.record_id for record in fast.ordered
    ]


def test_explicit_workload_spec_preserves_requested_class_mix() -> None:
    spec = WorkloadSpec(
        "test_mix",
        (("P5", 0.65), ("P10", 0.30), ("P30", 0.05)),
        4096,
        1.0,
        "baseline",
        "synthetic test mix",
    )
    records = generate_workload_from_spec(1000, 42, spec)
    assert sum(record.retention_class == "P5" for record in records) == 650
    assert sum(record.retention_class == "P10" for record in records) == 300
    assert sum(record.retention_class == "P30" for record in records) == 50
    assert records == generate_workload_from_spec(1000, 42, spec)


def test_factorization_keeps_a2_eligibility_and_toggles_rotation() -> None:
    records = generate_ledger(1000, 42)
    a2 = select_factorization(records, "A2", 2033)
    a3 = select_factorization(records, "A3", 2033)
    order_only = select_factorization(records, "A3-order-only", 2033)
    a2_rotate = select_factorization(records, "A2-rotate", 2033)
    a3_full = select_factorization(records, "A3-full", 2033)

    assert order_only.eligible_ids == a3.eligible_ids == a2.eligible_ids
    assert order_only.excluded_ids == a2.excluded_ids
    assert order_only.ordered == a3.ordered
    assert a2_rotate.ordered == a2.ordered
    assert a3_full.ordered == a3.ordered
    assert order_only.rotation is False
    assert a2_rotate.rotation is True
    assert a3_full.rotation is True
