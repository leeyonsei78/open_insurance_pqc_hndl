"""Deterministic synthetic insurance ledger generation.

This module never reads production data.  Every record is generated from the
CLI seed and contains only synthetic retention and payload-size attributes.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import asdict, dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Iterable

T0 = date(2025, 1, 1)
CLASS_RETENTION = {"P5": 5, "P10": 10, "P30": 30}
CLASS_SHARES = {"P5": 0.4, "P10": 0.4, "P30": 0.2}
MIN_PAYLOAD_BYTES = 1024
MAX_PAYLOAD_BYTES = 65536
MEDIAN_PAYLOAD_BYTES = 4096


@dataclass(frozen=True)
class WorkloadSpec:
    """Assumed synthetic workload parameters for robustness scenarios."""

    name: str
    class_shares: tuple[tuple[str, float], ...]
    payload_median_bytes: int
    payload_sigma: float
    expiry_mode: str
    description: str


WORKLOAD_SPECS = {
    "default_reference": WorkloadSpec(
        "default_reference",
        (("P5", 0.4), ("P10", 0.4), ("P30", 0.2)),
        MEDIAN_PAYLOAD_BYTES,
        1.0,
        "baseline",
        "baseline Appendix C generator",
    ),
    "short_retention_heavy": WorkloadSpec(
        "short_retention_heavy",
        (("P5", 0.65), ("P10", 0.30), ("P30", 0.05)),
        MEDIAN_PAYLOAD_BYTES,
        1.0,
        "baseline",
        "P5/P10-heavy class mix",
    ),
    "long_retention_heavy": WorkloadSpec(
        "long_retention_heavy",
        (("P5", 0.15), ("P10", 0.25), ("P30", 0.60)),
        MEDIAN_PAYLOAD_BYTES,
        1.0,
        "baseline",
        "P30-heavy class mix",
    ),
    "payload_heavy": WorkloadSpec(
        "payload_heavy",
        (("P5", 0.4), ("P10", 0.4), ("P30", 0.2)),
        32768,
        0.8,
        "baseline",
        "larger and less dispersed payloads",
    ),
    "recent_records": WorkloadSpec(
        "recent_records",
        (("P5", 0.4), ("P10", 0.4), ("P30", 0.2)),
        MEDIAN_PAYLOAD_BYTES,
        1.0,
        "recent_records",
        "recent records with near-full remaining retention",
    ),
}


@dataclass(frozen=True)
class SyntheticRecord:
    """One synthetic record in the migration ledger."""

    record_id: str
    retention_class: str
    start_date: str
    expires_at: str
    payload_bytes: int

    @property
    def expiry_year(self) -> int:
        return date.fromisoformat(self.expires_at).year

    @property
    def remaining_years(self) -> float:
        remaining_days = (date.fromisoformat(self.expires_at) - T0).days
        return max(0.0, remaining_days / 365.25)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _payload_size(rng: random.Random) -> int:
    value = math.exp(rng.normalvariate(math.log(MEDIAN_PAYLOAD_BYTES), 1.0))
    return max(MIN_PAYLOAD_BYTES, min(MAX_PAYLOAD_BYTES, round(value)))


def _class_list(n: int) -> list[str]:
    counts = {name: int(n * share) for name, share in CLASS_SHARES.items()}
    counts["P30"] += n - sum(counts.values())
    return [name for name, count in counts.items() for _ in range(count)]


def _class_list_for_shares(n: int, shares: tuple[tuple[str, float], ...]) -> list[str]:
    raw_counts = {name: n * share for name, share in shares}
    counts = {name: int(value) for name, value in raw_counts.items()}
    remainder = n - sum(counts.values())
    order = {name: index for index, (name, _) in enumerate(shares)}
    for name, _ in sorted(
        shares,
        key=lambda item: (-(raw_counts[item[0]] - counts[item[0]]), order[item[0]]),
    )[:remainder]:
        counts[name] += 1
    return [name for name, count in counts.items() for _ in range(count)]


def workload_profiles() -> tuple[str, ...]:
    """Return workload scenario names in stable reporting order."""

    return tuple(WORKLOAD_SPECS)


def generate_workload(
    n: int = 10_000, seed: int = 42, profile: str = "default_reference"
) -> list[SyntheticRecord]:
    """Generate a deterministic ledger under an assumed workload profile.

    ``default_reference`` delegates to :func:`generate_ledger` so the
    Appendix C baseline remains byte-for-byte unchanged. Other profiles alter
    only synthetic class shares, payload distribution, or expiry placement.
    """

    if profile not in WORKLOAD_SPECS:
        raise ValueError(f"unknown workload profile: {profile}")
    if profile == "default_reference":
        return generate_ledger(n, seed)
    return generate_workload_from_spec(n, seed, WORKLOAD_SPECS[profile])


def generate_workload_from_spec(
    n: int, seed: int, spec: WorkloadSpec
) -> list[SyntheticRecord]:
    """Generate a deterministic ledger from an explicit synthetic workload spec."""

    if n <= 0:
        raise ValueError("n must be positive")
    if not spec.class_shares:
        raise ValueError("class_shares must not be empty")
    if any(
        retention_class not in CLASS_RETENTION or share < 0.0
        for retention_class, share in spec.class_shares
    ):
        raise ValueError("class_shares contains an unknown class or negative share")
    if not math.isclose(
        sum(share for _, share in spec.class_shares), 1.0, abs_tol=1e-9
    ):
        raise ValueError("class_shares must sum to 1.0")
    if spec.payload_median_bytes <= 0 or spec.payload_sigma < 0:
        raise ValueError("payload parameters must be non-negative and non-zero")
    if spec.expiry_mode not in {"baseline", "recent_records"}:
        raise ValueError(f"unknown expiry mode: {spec.expiry_mode}")
    rng = random.Random(seed)
    classes = _class_list_for_shares(n, spec.class_shares)
    rng.shuffle(classes)
    records: list[SyntheticRecord] = []
    for index, retention_class in enumerate(classes, start=1):
        retention_years = CLASS_RETENTION[retention_class]
        if retention_class == "P30":
            retention_years = rng.uniform(30.0, 50.0)
        if spec.expiry_mode == "recent_records":
            elapsed_years = rng.uniform(0.05, 0.5)
        else:
            if retention_class == "P30":
                elapsed_years = rng.uniform(0.05, 20.0)
            else:
                elapsed_years = rng.uniform(0.05, retention_years - 0.05)
        start = T0 - timedelta(days=round(elapsed_years * 365.25))
        expires = start + timedelta(days=round(retention_years * 365.25))
        payload = math.exp(
            rng.normalvariate(math.log(spec.payload_median_bytes), spec.payload_sigma)
        )
        records.append(
            SyntheticRecord(
                record_id=f"REC-{index:06d}",
                retention_class=retention_class,
                start_date=start.isoformat(),
                expires_at=expires.isoformat(),
                payload_bytes=max(
                    MIN_PAYLOAD_BYTES,
                    min(MAX_PAYLOAD_BYTES, round(payload)),
                ),
            )
        )
    rng.shuffle(records)
    return records


def generate_ledger(n: int = 10_000, seed: int = 42) -> list[SyntheticRecord]:
    """Generate the PLAN.md Appendix C synthetic ledger."""

    if n <= 0:
        raise ValueError("n must be positive")
    rng = random.Random(seed)
    classes = _class_list(n)
    rng.shuffle(classes)
    records: list[SyntheticRecord] = []
    for index, retention_class in enumerate(classes, start=1):
        retention_years = CLASS_RETENTION[retention_class]
        if retention_class == "P30":
            elapsed_years = rng.uniform(0.05, 20.0)
            retention_years = rng.uniform(30.0, 50.0)
        else:
            elapsed_years = rng.uniform(0.05, retention_years - 0.05)
        start = T0 - timedelta(days=round(elapsed_years * 365.25))
        expires = start + timedelta(days=round(retention_years * 365.25))
        records.append(
            SyntheticRecord(
                record_id=f"REC-{index:06d}",
                retention_class=retention_class,
                start_date=start.isoformat(),
                expires_at=expires.isoformat(),
                payload_bytes=_payload_size(rng),
            )
        )
    rng.shuffle(records)
    return records


def jsonl_bytes(records: Iterable[SyntheticRecord]) -> bytes:
    """Serialize records deterministically for hashing and ignored raw logs."""

    lines = [
        json.dumps(
            record.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        for record in records
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def ledger_sha256(records: Iterable[SyntheticRecord]) -> str:
    return hashlib.sha256(jsonl_bytes(records)).hexdigest()


def write_jsonl(path: Path, records: Iterable[SyntheticRecord]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(jsonl_bytes(records))
