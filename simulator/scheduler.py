"""Deterministic discrete-event migration scheduler."""

from __future__ import annotations

import csv
import heapq
from dataclasses import dataclass
from pathlib import Path

from .ledger import SyntheticRecord
from .policy import PolicySelection, select_records


@dataclass(frozen=True)
class M1Timing:
    wrap_us: float
    unwrap_us: float
    rewrap_us: float
    wrapped_dek_bytes: int
    source: str


@dataclass(frozen=True)
class Completion:
    record_id: str
    completion_seconds: float
    eligible: bool
    kms_wait_ms: float
    rewrite_bytes: int


@dataclass(frozen=True)
class ScheduleResult:
    arm: str
    q_day: int
    kms_qps: int
    workers: int
    io_bytes_per_second: int
    timing: M1Timing
    completions: tuple[Completion, ...]
    makespan_seconds: float
    kms_busy_seconds: float
    cpu_busy_seconds: float
    io_busy_seconds: float
    kms_operations: int
    rewrite_bytes: int
    policy_definition: str


def load_m1_timing(path: Path) -> M1Timing:
    """Read the measured native ML-KEM timing and size source."""

    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    target = {
        row["operation"]: row
        for row in rows
        if row["suite"] == "ml-kem-768-native" and row["backend"] == "native"
    }
    if "wrap" not in target or "unwrap" not in target:
        raise ValueError("M1 native ML-KEM wrap/unwrap rows are missing")
    calibration_path = path.with_name("m2_rewrap_calibration.csv")
    rewrap_us = float(target["rewrap"]["p50_us"])
    source = str(path).replace("\\", "/")
    if calibration_path.exists():
        calibration_rows = list(
            csv.DictReader(calibration_path.open(encoding="utf-8", newline=""))
        )
        if calibration_rows:
            rewrap_us = float(calibration_rows[0]["p50_us"])
            source = f"{source};" f"{str(calibration_path).replace(chr(92), '/')}"
    size_path = path.with_name("size_table.csv")
    size_rows = list(csv.DictReader(size_path.open(encoding="utf-8", newline="")))
    size_row = next(
        (
            row
            for row in size_rows
            if row["suite"] == "ml-kem-768-native" and row["backend"] == "native"
        ),
        None,
    )
    if size_row is None:
        raise ValueError("M1 native ML-KEM size row is missing")
    return M1Timing(
        wrap_us=float(target["wrap"]["p50_us"]),
        unwrap_us=float(target["unwrap"]["p50_us"]),
        rewrap_us=rewrap_us,
        wrapped_dek_bytes=int(size_row["wrapped_dek_bytes"]),
        source=source,
    )


def _simulate_selection(
    records: list[SyntheticRecord],
    *,
    selection: PolicySelection,
    arm: str,
    q_day: int,
    kms_qps: int,
    workers: int,
    io_bytes_per_second: int,
    timing: M1Timing,
) -> ScheduleResult:
    """Run a two-KMS-call-per-record simulation for a chosen selection."""

    if kms_qps <= 0 or workers <= 0 or io_bytes_per_second <= 0:
        raise ValueError("kms_qps, workers, and io_bytes_per_second must be positive")
    worker_heap = [(0.0, worker_id) for worker_id in range(workers)]
    heapq.heapify(worker_heap)
    kms_available = 0.0
    io_available = 0.0
    completions: dict[str, Completion] = {
        record.record_id: Completion(record.record_id, 0.0, False, 0.0, 0)
        for record in records
        if record.record_id in selection.excluded_ids
    }
    cpu_busy = 0.0
    io_busy = 0.0
    kms_waits: list[float] = []
    for record in selection.ordered:
        worker_ready, worker_id = heapq.heappop(worker_heap)
        unwrap_start = max(worker_ready, kms_available)
        unwrap_finish = unwrap_start + 1.0 / kms_qps
        kms_available = unwrap_finish
        wrap_start = max(unwrap_finish, kms_available)
        wrap_finish = wrap_start + 1.0 / kms_qps
        kms_available = wrap_finish
        kms_waits.extend(
            [
                max(0.0, unwrap_start - worker_ready),
                max(0.0, wrap_start - unwrap_finish),
            ]
        )
        cpu_seconds = timing.rewrap_us / 1_000_000.0
        rewrite_bytes = (
            record.payload_bytes + timing.wrapped_dek_bytes
            if selection.rotation
            else timing.wrapped_dek_bytes
        )
        io_start = max(wrap_finish + cpu_seconds, io_available)
        io_seconds = rewrite_bytes / io_bytes_per_second
        io_finish = io_start + io_seconds
        worker_finish = max(wrap_finish + cpu_seconds, io_finish)
        io_available = io_finish
        cpu_busy += cpu_seconds
        io_busy += io_seconds
        completions[record.record_id] = Completion(
            record.record_id,
            worker_finish,
            True,
            (sum(kms_waits[-2:]) * 1000.0),
            rewrite_bytes,
        )
        heapq.heappush(worker_heap, (worker_finish, worker_id))
    makespan = max(
        (item.completion_seconds for item in completions.values()), default=0.0
    )
    return ScheduleResult(
        arm=arm,
        q_day=q_day,
        kms_qps=kms_qps,
        workers=workers,
        io_bytes_per_second=io_bytes_per_second,
        timing=timing,
        completions=tuple(completions[record.record_id] for record in records),
        makespan_seconds=makespan,
        kms_busy_seconds=(2 * len(selection.eligible_ids)) / kms_qps,
        cpu_busy_seconds=cpu_busy,
        io_busy_seconds=io_busy,
        kms_operations=2 * len(selection.eligible_ids),
        rewrite_bytes=sum(item.rewrite_bytes for item in completions.values()),
        policy_definition=selection.definition,
    )


def simulate(
    records: list[SyntheticRecord],
    *,
    arm: str,
    q_day: int,
    kms_qps: int,
    workers: int,
    io_bytes_per_second: int,
    timing: M1Timing,
) -> ScheduleResult:
    """Run a two-KMS-call-per-record migration simulation."""

    return _simulate_selection(
        records,
        selection=select_records(records, arm, q_day),
        arm=arm,
        q_day=q_day,
        kms_qps=kms_qps,
        workers=workers,
        io_bytes_per_second=io_bytes_per_second,
        timing=timing,
    )


def simulate_selection(
    records: list[SyntheticRecord],
    *,
    selection: PolicySelection,
    arm: str,
    q_day: int,
    kms_qps: int,
    workers: int,
    io_bytes_per_second: int,
    timing: M1Timing,
) -> ScheduleResult:
    """Run the scheduler with an externally constructed deterministic policy."""

    return _simulate_selection(
        records,
        selection=selection,
        arm=arm,
        q_day=q_day,
        kms_qps=kms_qps,
        workers=workers,
        io_bytes_per_second=io_bytes_per_second,
        timing=timing,
    )
