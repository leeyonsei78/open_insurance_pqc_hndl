"""Retention-aware migration policies for M2."""

from __future__ import annotations

from dataclasses import dataclass
from statistics import median
from typing import Iterable

from .ledger import SyntheticRecord

ARMS = ("A0", "A1", "A2", "A3", "B1")
ARM_DEFINITIONS = {
    "A0": "FIFO in deterministic shuffled ledger order",
    "A1": "P30 then P10 then P5; each class by earliest expiry",
    "A2": "A1 after excluding records expiring on or before Q-day",
    "A3": (
        "adaptive risk-per-rewrite-byte priority among A2 eligible records; "
        "DEK rotation rewrites payload plus wrapped DEK"
    ),
    "B1": "earliest-expiry-first (EDF) baseline over all records",
}


@dataclass(frozen=True)
class PolicySelection:
    ordered: tuple[SyntheticRecord, ...]
    eligible_ids: frozenset[str]
    excluded_ids: frozenset[str]
    rotation: bool
    definition: str


def _tier_key(record: SyntheticRecord) -> tuple[int, str, str]:
    return (
        {"P30": 0, "P10": 1, "P5": 2}[record.retention_class],
        record.expires_at,
        record.record_id,
    )


def _adaptive_order(records: Iterable[SyntheticRecord]) -> tuple[SyntheticRecord, ...]:
    chosen = list(records)
    typical_payload = median(record.payload_bytes for record in chosen) if chosen else 1
    # Recompute the choice after every selection.  This is intentionally
    # adaptive: it trades retention risk against rewrite pressure.
    ordered: list[SyntheticRecord] = []
    while chosen:
        chosen.sort(
            key=lambda record: (
                -record.remaining_years
                / (1.0 + record.payload_bytes / typical_payload),
                record.expires_at,
                record.record_id,
            )
        )
        ordered.append(chosen.pop(0))
    return tuple(ordered)


def select_continuous(records: list[SyntheticRecord]) -> PolicySelection:
    """Select all records by descending continuous remaining retention."""

    ordered = tuple(
        sorted(
            records,
            key=lambda record: (
                -record.remaining_years,
                record.expires_at,
                record.record_id,
            ),
        )
    )
    eligible = frozenset(record.record_id for record in ordered)
    return PolicySelection(
        ordered,
        eligible,
        frozenset(),
        False,
        "continuous remaining-retention priority (descending r_i)",
    )


def select_records(
    records: list[SyntheticRecord], arm: str, q_day: int
) -> PolicySelection:
    """Return deterministic order and policy-exclusion metadata."""

    if arm not in ARMS:
        raise ValueError(f"unknown arm: {arm}")
    if arm == "A0":
        ordered = tuple(records)
        eligible = frozenset(record.record_id for record in records)
        return PolicySelection(
            ordered, eligible, frozenset(), False, ARM_DEFINITIONS[arm]
        )

    tiered = sorted(records, key=_tier_key)
    if arm == "A1":
        eligible = frozenset(record.record_id for record in tiered)
        return PolicySelection(
            tuple(tiered), eligible, frozenset(), False, ARM_DEFINITIONS[arm]
        )
    if arm == "B1":
        ordered = tuple(
            sorted(records, key=lambda record: (record.expires_at, record.record_id))
        )
        eligible = frozenset(record.record_id for record in ordered)
        return PolicySelection(
            ordered, eligible, frozenset(), False, ARM_DEFINITIONS[arm]
        )

    eligible_records = [record for record in tiered if record.expiry_year > q_day]
    excluded = frozenset(
        record.record_id for record in records if record.expiry_year <= q_day
    )
    eligible = frozenset(record.record_id for record in eligible_records)
    if arm == "A2":
        return PolicySelection(
            tuple(eligible_records),
            eligible,
            excluded,
            False,
            ARM_DEFINITIONS[arm],
        )
    return PolicySelection(
        _adaptive_order(eligible_records),
        eligible,
        excluded,
        True,
        ARM_DEFINITIONS[arm],
    )
