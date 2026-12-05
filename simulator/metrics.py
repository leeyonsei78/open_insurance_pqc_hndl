"""Exposure and resource metrics for M2."""

from __future__ import annotations

from typing import Any

from .ledger import SyntheticRecord
from .scheduler import ScheduleResult


def _quantile(values: list[float], probability: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def summarize(records: list[SyntheticRecord], result: ScheduleResult) -> dict[str, Any]:
    completion_by_id = {item.record_id: item for item in result.completions}
    completion_days = [
        completion_by_id[record.record_id].completion_seconds / 86400.0
        for record in records
    ]
    eligible_days = [
        completion_by_id[record.record_id].completion_seconds / 86400.0
        for record in records
        if completion_by_id[record.record_id].eligible
    ]
    weighted_total = sum(record.remaining_years for record in records)
    weighted_exposure = sum(
        record.remaining_years
        * completion_by_id[record.record_id].completion_seconds
        / 86400.0
        for record in records
    )
    makespan_days = result.makespan_seconds / 86400.0
    return {
        "arm": result.arm,
        "backend": "native",
        "scheme": "ml-kem-768-native",
        "q_day": result.q_day,
        "kms_qps": result.kms_qps,
        "workers": result.workers,
        "n": len(records),
        "eligible_records": sum(item.eligible for item in result.completions),
        "excluded_records": sum(not item.eligible for item in result.completions),
        "exclusion_rate": sum(not item.eligible for item in result.completions)
        / len(records),
        "E_u_record_days": sum(completion_days),
        "E_w_days": weighted_exposure / weighted_total if weighted_total else 0.0,
        "p95_completion_day": _quantile(completion_days, 0.95),
        "p95_eligible_completion_day": _quantile(eligible_days, 0.95),
        "makespan_days": makespan_days,
        "ew_over_makespan": (
            weighted_exposure / weighted_total / makespan_days
            if weighted_total and makespan_days
            else 0.0
        ),
        "kms_operations": result.kms_operations,
        "rewrite_bytes": result.rewrite_bytes,
        "payload_bytes_rewritten": (
            sum(
                record.payload_bytes
                for record in records
                if completion_by_id[record.record_id].eligible
            )
            if result.arm == "A3"
            else 0
        ),
        "kms_utilization_pct": (
            100.0 * result.kms_busy_seconds / result.makespan_seconds
            if result.makespan_seconds
            else 0.0
        ),
        "cpu_utilization_pct": (
            100.0 * result.cpu_busy_seconds / (result.workers * result.makespan_seconds)
            if result.makespan_seconds
            else 0.0
        ),
        "io_utilization_pct": (
            100.0 * result.io_busy_seconds / result.makespan_seconds
            if result.makespan_seconds
            else 0.0
        ),
        "kms_wait_p95_ms": _quantile(
            [item.kms_wait_ms for item in result.completions if item.eligible], 0.95
        ),
        "policy_definition": result.policy_definition,
    }
