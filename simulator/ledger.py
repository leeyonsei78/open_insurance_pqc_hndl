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
