"""Additional pre-registered experiment E4: AWS KMS/S3 migration at 1,000 records.

Pre-registered in ``paper/artifacts/extra_prereg.json`` (experiment E4, H9).

For each cell (client workers x arm) the script migrates the synthetic sidecars
of one ordering: S3 ``GetObject`` of the source sidecar, KMS ``ReEncrypt`` of
the wrapped DEK from a temporary source key to a temporary target key, and S3
``PutObject`` of the new sidecar under a cell-specific prefix. The source
sidecars stay untouched, so every cell starts from the same state. 50 warm-up
migrations per cell are excluded.

Nothing here is production data: the 1,000 records are the synthetic seed-42
ledger, and each DEK is 32 random bytes that never leave process memory.
Temporary keys and the temporary bucket are created by this script and removed
in a ``finally`` block (objects and bucket deleted, keys scheduled for deletion
after 7 days). No secret, account id, key id or bucket name is written to any
artifact.

Credentials are read from AWS_PQC_ACCESS_KEY_ID / AWS_PQC_SECRET_ACCESS_KEY (or
the standard AWS environment variables), as in ``crypto/aws_anvil_e2e.py``.

Usage (PowerShell):
    python -m crypto.aws_scale_e4 --dry-run      # request counts and cost estimate only
    python -m crypto.aws_scale_e4                # real run (asks for confirmation)
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import queue
import secrets
import statistics
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"

REGION = "ap-northeast-2"
N_RECORDS = 1000
SEED = 42
Q_DAY = 2033
WARMUP = 50
WORKERS = (1, 4, 16)
ARMS = ("A0", "A2", "B1")
VERIFY_PER_CELL = 20
POPULATE_THREADS = 16
SIDECAR_BYTES = 1024  # 1 KiB, as pre-registered; a symmetric KMS ciphertext fits
SIDECAR_MAGIC = b"PQC-HNDL/1\x00\x00\x00\x00\x00\x00"
SIDECAR_HEADER = len(SIDECAR_MAGIC) + 4
BASELINE_P50_MS = 525.727  # aws_anvil_e2e_summary.csv, offchain_aws p50 (10 records)
DEFAULT_MAX_USD = 1.00

# Public on-demand prices for ap-northeast-2, read from the AWS Price List API
# (AmazonS3 offer published 2026-12-14, awskms offer published 2026-12-10).
# Taxes, free-tier allowances and data transfer (well under the 100 GB/month
# free outbound allowance) are not included, so the estimate is an upper bound
# for request charges.
PRICES_USD = {
    "kms_request": 0.03 / 10_000,
    "kms_key_month": 1.00,
    "s3_put_class": 0.0045 / 1_000,  # PUT, COPY, POST, LIST
    "s3_get_class": 0.00035 / 1_000,  # GET and other requests
}
PRICE_SOURCE = (
    "AWS Price List API, ap-northeast-2: AmazonS3 offer 2026-12-14, awskms offer 2026-12-10"
)
HOURS_PER_MONTH = 730.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git_snapshot() -> tuple[str, bool]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout
    return commit, bool(status.strip())


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path)


def _quantile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    pos = (len(ordered) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def serialize_sidecar(wrapped: bytes) -> bytes:
    header = SIDECAR_MAGIC + struct.pack(">I", len(wrapped))
    body = header + wrapped
    if len(body) > SIDECAR_BYTES:
        raise ValueError("wrapped DEK does not fit in a 1 KiB sidecar")
    return body + b"\x00" * (SIDECAR_BYTES - len(body))


def parse_sidecar(blob: bytes) -> bytes:
    if blob[: len(SIDECAR_MAGIC)] != SIDECAR_MAGIC:
        raise ValueError("sidecar envelope magic mismatch")
    (length,) = struct.unpack(">I", blob[len(SIDECAR_MAGIC) : SIDECAR_HEADER])
    wrapped = blob[SIDECAR_HEADER : SIDECAR_HEADER + length]
    if len(wrapped) != length:
        raise ValueError("sidecar envelope is truncated")
    return wrapped


# --------------------------------------------------------------------------
# Plan and cost estimate (no AWS call)
# --------------------------------------------------------------------------


def build_plan() -> dict[str, Any]:
    from simulator.ledger import generate_ledger
    from simulator.policy import select_records

    records = generate_ledger(N_RECORDS, SEED)
    orders = {arm: [r.record_id for r in select_records(records, arm, Q_DAY).ordered] for arm in ARMS}
    warm_ids = [f"WARM-{i:03d}" for i in range(WARMUP)]
    cells = [(workers, arm) for workers in WORKERS for arm in ARMS]
    migrations = sum(WARMUP + len(orders[arm]) for _workers, arm in cells)
    populate = N_RECORDS + WARMUP
    verify = VERIFY_PER_CELL * len(cells)
    return {
        "records": records,
        "orders": orders,
        "warm_ids": warm_ids,
        "cells": cells,
        "migrations": migrations,
        "populate": populate,
        "verify": verify,
    }


def estimate(plan: dict[str, Any], hours: float = 2.0) -> dict[str, Any]:
    migrations = plan["migrations"]
    populate = plan["populate"]
    verify = plan["verify"]
    # KMS: Encrypt per populated sidecar, ReEncrypt per migration (counted as two
    # requests to stay on the safe side), Decrypt per verification, plus a few
    # key-management calls.
    kms_requests = populate + 2 * migrations + verify + 20
    s3_put = populate + migrations + 20  # PutObject + LIST + bucket calls
    s3_get = migrations + 20
    lines = {
        "kms_requests": kms_requests,
        "s3_put_class_requests": s3_put,
        "s3_get_class_requests": s3_get,
        "kms_keys": 2,
        "assumed_key_hours": hours,
    }
    cost = {
        "kms_requests_usd": kms_requests * PRICES_USD["kms_request"],
        "kms_keys_usd": 2 * PRICES_USD["kms_key_month"] * hours / HOURS_PER_MONTH,
        "s3_put_usd": s3_put * PRICES_USD["s3_put_class"],
        "s3_get_usd": s3_get * PRICES_USD["s3_get_class"],
    }
    cost["total_usd"] = sum(cost.values())
    return {"counts": lines, "cost": cost, "price_source": PRICE_SOURCE}


def _print_estimate(plan: dict[str, Any], est: dict[str, Any]) -> None:
    print("E4 plan (region %s, N=%d, seed %d, warm-up %d per cell)" % (REGION, N_RECORDS, SEED, WARMUP))
    for workers, arm in plan["cells"]:
        print(f"  cell workers={workers:<2} arm={arm}: {WARMUP} warm-up + {len(plan['orders'][arm])} measured")
    print(f"  migrations (GetObject + ReEncrypt + PutObject): {plan['migrations']}")
    for key, value in est["counts"].items():
        print(f"  {key}: {value}")
    for key, value in est["cost"].items():
        print(f"  {key}: ${value:.4f}")
    print(f"  prices: {est['price_source']} (before tax and free tier)")


# --------------------------------------------------------------------------
# AWS run
# --------------------------------------------------------------------------


def _session():
    import boto3

    ak = os.environ.get("AWS_PQC_ACCESS_KEY_ID") or os.environ.get("AWS_ACCESS_KEY_ID")
    sk = os.environ.get("AWS_PQC_SECRET_ACCESS_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY")
    kwargs: dict[str, Any] = {"region_name": REGION}
    if ak and sk:
        kwargs["aws_access_key_id"] = ak
        kwargs["aws_secret_access_key"] = sk
    return boto3.Session(**kwargs)


def _key_policy(caller_arn: str) -> str:
    # Used in memory only; the ARN holds the account id and is never written out.
    account_id = caller_arn.split(":")[4]
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "EnableRootPermissions",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                },
                {
                    "Sid": "AllowBenchUserCryptoOps",
                    "Effect": "Allow",
                    "Principal": {"AWS": caller_arn},
                    "Action": [
                        "kms:DescribeKey",
                        "kms:Encrypt",
                        "kms:Decrypt",
                        "kms:ReEncrypt*",
                        "kms:ScheduleKeyDeletion",
                        "kms:PutKeyPolicy",
                    ],
                    "Resource": "*",
                },
            ],
        }
    )


def _migrate_one(kms, s3, bucket: str, dst_key: str, record_id: str, prefix: str) -> dict[str, Any]:
    started = time.perf_counter()
    t0 = time.perf_counter()
    got = s3.get_object(Bucket=bucket, Key=f"src/{record_id}.dek")
    blob = got["Body"].read()
    get_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    reenc = kms.re_encrypt(CiphertextBlob=parse_sidecar(blob), DestinationKeyId=dst_key)
    kms_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    put = s3.put_object(Bucket=bucket, Key=f"{prefix}/{record_id}.dek", Body=serialize_sidecar(reenc["CiphertextBlob"]))
    put_ms = (time.perf_counter() - t0) * 1000.0
    retries = sum(
        int(resp.get("ResponseMetadata", {}).get("RetryAttempts", 0)) for resp in (got, reenc, put)
    )
    return {
        "get_ms": get_ms,
        "kms_reencrypt_ms": kms_ms,
        "put_ms": put_ms,
        "migration_ms": (time.perf_counter() - started) * 1000.0,
        "sdk_retries": retries,
    }


class _QueueFailure(Exception):
    def __init__(self, cause: BaseException, remaining: list[str]):
        super().__init__(str(cause))
        self.cause = cause
        self.remaining = remaining


def _run_queue(kms, s3, bucket, dst_key, record_ids, workers, prefix, rows_sink, start_epoch, deadline=None):
    """Migrate ``record_ids`` with ``workers`` threads.

    ``rows_sink`` receives each completed row (mutated in place so a caller can
    keep progress if an error stops the queue). ``start_epoch`` is the wall-clock
    start of the timed window, so completion times stay continuous when a cell
    is resumed in a later process. If ``deadline`` (epoch seconds) passes, no
    new record is started and the unstarted ids are returned as ``remaining``.
    """
    work: queue.Queue[str] = queue.Queue()
    for record_id in record_ids:
        work.put(record_id)
    lock = threading.Lock()
    start = threading.Event()
    errors: list[BaseException] = []
    failed: list[str] = []

    def worker() -> None:
        start.wait()
        try:
            while True:
                if deadline is not None and time.time() >= deadline:
                    return
                try:
                    record_id = work.get_nowait()
                except queue.Empty:
                    return
                try:
                    row = _migrate_one(kms, s3, bucket, dst_key, record_id, prefix)
                except BaseException:  # noqa: BLE001 - surfaced after join
                    failed.append(record_id)
                    raise
                row["record_id"] = record_id
                row["completion_s"] = time.time() - start_epoch
                with lock:
                    rows_sink.append(row)
        except BaseException as exc:  # noqa: BLE001 - surfaced after join
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    start.set()
    for thread in threads:
        thread.join()
    elapsed = time.time() - start_epoch
    remaining = failed + list(work.queue)
    if errors:
        raise _QueueFailure(errors[0], remaining)
    return elapsed, remaining


def _load_state(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _save_state(path: Path, state: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def run(
    out: Path,
    max_usd: float,
    assume_yes: bool,
    allow_dirty: bool,
    state_path: Path | None = None,
    budget_seconds: float | None = None,
) -> dict[str, Any] | None:
    """Run E4. Returns the summary, or ``None`` when paused at a checkpoint.

    With ``state_path`` the run is resumable: temporary AWS resources and
    per-cell progress are kept in that file (outside the repository) so an
    execution environment with a per-command time limit can finish the run in
    several invocations. A cell interrupted this way records the wall-clock
    gap (``resume_gap_s``) and counts it in its makespan and completion times.
    """
    from botocore.config import Config

    plan = build_plan()
    est = estimate(plan)
    state_file = Path(state_path) if state_path else None
    state = _load_state(state_file) if state_file and state_file.exists() else None
    fresh = state is None
    if fresh:
        _print_estimate(plan, est)
        if est["cost"]["total_usd"] > max_usd:
            raise SystemExit(f"estimate ${est['cost']['total_usd']:.4f} exceeds --max-usd {max_usd}")
        commit, dirty = _git_snapshot()
        if dirty and not allow_dirty:
            raise RuntimeError("E4 requires a clean Git worktree")
        if not assume_yes:
            answer = input("Create temporary AWS resources and run E4? Type yes to continue: ")
            if answer.strip().lower() != "yes":
                raise SystemExit("cancelled; nothing was created")
    else:
        if _git_snapshot()[1] and not allow_dirty:
            raise RuntimeError("E4 requires a clean Git worktree")
        commit, dirty = state["git_commit"], state["dirty"]
        print(
            f"resuming E4 checkpoint: next_cell={state['next_cell']}, "
            f"invocation={state['invocations'] + 1}"
        )

    started_at = _utc_now() if fresh else state["started_at"]
    call_start = time.time()
    deadline = call_start + budget_seconds if budget_seconds else None

    session = _session()
    config = Config(max_pool_connections=max(WORKERS) + 8, retries={"mode": "standard", "max_attempts": 10})
    kms = session.client("kms", config=config)
    s3 = session.client("s3", config=config)

    records = plan["records"]
    weighted_total = sum(r.remaining_years for r in records)
    weight = {r.record_id: r.remaining_years for r in records}

    if fresh:
        sts = session.client("sts")
        caller_arn = sts.get_caller_identity()["Arn"]
        state = {
            "version": 1,
            "started_at": started_at,
            "git_commit": commit,
            "dirty": dirty,
            "bucket": f"pqc-hndl-e4-{secrets.token_hex(6)}",
            "keys": {},
            "populated": False,
            "dek_digest": {},
            "next_cell": 0,
            "completed_cells": [],
            "run_rows": [],
            "current": None,
            "invocations": 0,
            "budget_seconds": budget_seconds,
        }
        if state_file:
            _save_state(state_file, state)
        policy = _key_policy(caller_arn)
        for label in ("src", "dst"):
            state["keys"][label] = kms.create_key(
                Description=f"Temporary E4 {label} key (pqc-hndl synthetic benchmark; scheduled for deletion)",
                KeyUsage="ENCRYPT_DECRYPT",
                KeySpec="SYMMETRIC_DEFAULT",
                Policy=policy,
            )["KeyMetadata"]["KeyId"]
            if state_file:
                _save_state(state_file, state)
        s3.create_bucket(Bucket=state["bucket"], CreateBucketConfiguration={"LocationConstraint": REGION})
        if state_file:
            _save_state(state_file, state)

    state["invocations"] += 1
    if state["current"] and state["current"]["stage"] == "measure" and state["current"]["start_epoch"] is not None:
        cur0 = state["current"]
        ordered0 = plan["orders"][cur0["arm"]]
        if cur0["rows"] or len(cur0["measured_remaining"]) < len(ordered0):
            gap = call_start - cur0["last_active_epoch"]
            cur0["gaps_s"].append(gap)
            print(f"resuming cell {cur0['cell']} after {gap:.1f} s gap")
    if state_file:
        _save_state(state_file, state)

    bucket = state["bucket"]
    keys = state["keys"]

    if not state["populated"]:
        def populate(record_id: str) -> None:
            dek = secrets.token_bytes(32)
            wrapped = kms.encrypt(KeyId=keys["src"], Plaintext=dek)["CiphertextBlob"]
            s3.put_object(Bucket=bucket, Key=f"src/{record_id}.dek", Body=serialize_sidecar(wrapped))
            state["dek_digest"][record_id] = hashlib.sha256(dek).hexdigest()

        ids = plan["warm_ids"] + [r.record_id for r in records]
        with ThreadPoolExecutor(max_workers=POPULATE_THREADS) as pool:
            list(pool.map(populate, ids))
        state["populated"] = True
        if state_file:
            _save_state(state_file, state)

    cells = plan["cells"]
    try:
        while True:
            if state["current"] is None:
                if state["next_cell"] >= len(cells):
                    break
                if deadline is not None and time.time() >= deadline:
                    break
                cell_index = state["next_cell"]
                workers, arm = cells[cell_index]
                state["current"] = {
                    "cell": cell_index,
                    "workers": workers,
                    "arm": arm,
                    "prefix": f"cell{cell_index:02d}",
                    "stage": "warmup",
                    "warm_remaining": list(plan["warm_ids"]),
                    "measured_remaining": None,
                    "start_epoch": None,
                    "rows": [],
                    "gaps_s": [],
                    "last_active_epoch": time.time(),
                }
                if state_file:
                    _save_state(state_file, state)
            cur = state["current"]
            cell_index, workers, arm = cur["cell"], cur["workers"], cur["arm"]
            prefix = cur["prefix"]

            if cur["stage"] == "warmup":
                if deadline is not None and time.time() >= deadline:
                    break
                try:
                    _, rem = _run_queue(
                        kms, s3, bucket, keys["dst"], cur["warm_remaining"], workers,
                        prefix + "w", [], time.time(), deadline,
                    )
                except _QueueFailure as exc:
                    cur["warm_remaining"] = exc.remaining
                    cur["last_active_epoch"] = time.time()
                    if state_file:
                        _save_state(state_file, state)
                    raise exc.cause
                cur["warm_remaining"] = rem
                cur["last_active_epoch"] = time.time()
                if rem:
                    break
                cur["stage"] = "measure"
                cur["start_epoch"] = time.time()
                cur["measured_remaining"] = list(plan["orders"][arm])
                cur["rows"] = []
                if state_file:
                    _save_state(state_file, state)

            if cur["stage"] == "measure":
                if deadline is not None and time.time() >= deadline:
                    break
                try:
                    elapsed, rem = _run_queue(
                        kms, s3, bucket, keys["dst"], cur["measured_remaining"], workers,
                        prefix, cur["rows"], cur["start_epoch"], deadline,
                    )
                except _QueueFailure as exc:
                    cur["measured_remaining"] = exc.remaining
                    cur["last_active_epoch"] = time.time()
                    if state_file:
                        _save_state(state_file, state)
                    raise exc.cause
                cur["measured_remaining"] = rem
                cur["last_active_epoch"] = time.time()
                if rem:
                    break

                rows = cur["rows"]
                ordered = plan["orders"][arm]
                completion = {row["record_id"]: row["completion_s"] for row in rows}
                exposure_days = sum(weight[rid] * completion.get(rid, 0.0) / 86400.0 for rid in weight)
                sample = ordered[:: max(1, len(ordered) // VERIFY_PER_CELL)][:VERIFY_PER_CELL]
                verified = 0
                for record_id in sample:
                    blob = s3.get_object(Bucket=bucket, Key=f"{prefix}/{record_id}.dek")["Body"].read()
                    dek = kms.decrypt(CiphertextBlob=parse_sidecar(blob), KeyId=keys["dst"])["Plaintext"]
                    verified += hashlib.sha256(dek).hexdigest() == state["dek_digest"][record_id]
                latencies = [row["migration_ms"] for row in rows]
                cell_row = {
                    "cell": cell_index,
                    "workers": workers,
                    "arm": arm,
                    "migrated": len(rows),
                    "verified_sample": verified,
                    "verify_sample_size": len(sample),
                    "E_w_days": exposure_days / weighted_total,
                    "E_w_seconds": exposure_days / weighted_total * 86400.0,
                    "makespan_s": elapsed,
                    "throughput_per_s": len(rows) / elapsed if elapsed else 0.0,
                    "latency_p50_ms": _quantile(latencies, 0.50),
                    "latency_p95_ms": _quantile(latencies, 0.95),
                    "get_p50_ms": _quantile([r["get_ms"] for r in rows], 0.50),
                    "kms_reencrypt_p50_ms": _quantile([r["kms_reencrypt_ms"] for r in rows], 0.50),
                    "put_p50_ms": _quantile([r["put_ms"] for r in rows], 0.50),
                    "sdk_retries": sum(r["sdk_retries"] for r in rows),
                    "resume_count": len(cur["gaps_s"]),
                    "resume_gap_s": round(sum(cur["gaps_s"]), 3),
                }
                state["completed_cells"].append(cell_row)
                for seq, row in enumerate(sorted(rows, key=lambda r: r["completion_s"])):
                    state["run_rows"].append(
                        {
                            "cell": cell_index,
                            "workers": workers,
                            "arm": arm,
                            "seq": seq,
                            "record_id": row["record_id"],
                            "get_ms": round(row["get_ms"], 3),
                            "kms_reencrypt_ms": round(row["kms_reencrypt_ms"], 3),
                            "put_ms": round(row["put_ms"], 3),
                            "migration_ms": round(row["migration_ms"], 3),
                            "completion_s": round(row["completion_s"], 6),
                            "sdk_retries": row["sdk_retries"],
                        }
                    )
                print(
                    f"cell {cell_index} workers={workers} arm={arm}: E_w={cell_row['E_w_seconds']:.3f} s, "
                    f"p50={cell_row['latency_p50_ms']:.1f} ms, makespan={elapsed:.1f} s"
                )
                state["next_cell"] += 1
                state["current"] = None
                if state_file:
                    _save_state(state_file, state)
    except BaseException:
        if state_file and state["current"] is not None:
            state["current"]["last_active_epoch"] = time.time()
            _save_state(state_file, state)
        raise

    if state["next_cell"] < len(cells) or state["current"] is not None:
        if state_file:
            _save_state(state_file, state)
        print(
            json.dumps(
                {
                    "status": "paused",
                    "next_cell": state["next_cell"],
                    "invocation": state["invocations"],
                }
            )
        )
        return None

    cleanup: dict[str, Any] = {}
    deleted = 0
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
                deleted += len(batch)
        s3.delete_bucket(Bucket=bucket)
        cleanup["s3_bucket_deleted"] = True
    except Exception as exc:  # noqa: BLE001
        cleanup["s3_bucket_deleted"] = f"error:{type(exc).__name__}"
    cleanup["s3_objects_deleted"] = deleted
    for label, key_id in keys.items():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
            cleanup[f"kms_{label}_key_deletion"] = "scheduled_7d"
        except Exception as exc:  # noqa: BLE001
            cleanup[f"kms_{label}_key_deletion"] = f"error:{type(exc).__name__}"
    print("cleanup:", json.dumps(cleanup))

    execution = {
        "invocations": state["invocations"],
        "budget_seconds_per_invocation": state.get("budget_seconds"),
        "resumed_cells": [
            {
                "cell": c["cell"],
                "workers": c["workers"],
                "arm": c["arm"],
                "resume_count": c["resume_count"],
                "resume_gap_s": c["resume_gap_s"],
            }
            for c in state["completed_cells"]
            if c["resume_count"]
        ],
    }
    summary = _write_artifacts(
        out, state["run_rows"], state["completed_cells"], cleanup, est, commit, dirty, started_at, execution
    )
    if state_file and state_file.exists():
        state_file.unlink()
    return summary


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _write_artifacts(out, run_rows, cell_rows, cleanup, est, commit, dirty, started_at, execution=None):
    out.mkdir(parents=True, exist_ok=True)
    by = {(c["workers"], c["arm"]): c for c in cell_rows}
    for cell in cell_rows:
        a0 = by.get((cell["workers"], "A0"))
        cell["A2_reduction_vs_A0"] = (
            1.0 - by[(cell["workers"], "A2")]["E_w_seconds"] / a0["E_w_seconds"]
            if a0 and (cell["workers"], "A2") in by and a0["E_w_seconds"]
            else ""
        )
        cell["B1_over_A0"] = (
            by[(cell["workers"], "B1")]["E_w_seconds"] / a0["E_w_seconds"]
            if a0 and (cell["workers"], "B1") in by and a0["E_w_seconds"]
            else ""
        )
    runs_path = out / "extra_e4_aws_runs.csv"
    cells_path = out / "extra_e4_aws_cells.csv"
    _write_csv(runs_path, run_rows)
    _write_csv(cells_path, cell_rows)
    summary = {
        "run_id": f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-extra_e4_aws",
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "extra_e4_aws",
        "preregistration": "paper/artifacts/extra_prereg.json",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "region": REGION,
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
            "boto3": importlib.metadata.version("boto3"),
        },
        "params": {
            "n_records": N_RECORDS,
            "seed": SEED,
            "q_day": Q_DAY,
            "warmup_per_cell": WARMUP,
            "workers": list(WORKERS),
            "arms": list(ARMS),
            "sidecar_bytes": SIDECAR_BYTES,
            "verify_per_cell": VERIFY_PER_CELL,
            "baseline_p50_ms": BASELINE_P50_MS,
        },
        "cost_estimate": est,
        "cleanup": cleanup,
        "execution": execution,
        "artifacts": {
            "runs": _rel(runs_path),
            "cells": _rel(cells_path),
            "runs_sha256": hashlib.sha256(runs_path.read_bytes()).hexdigest(),
            "cells_sha256": hashlib.sha256(cells_path.read_bytes()).hexdigest(),
        },
    }
    (out / "extra_e4_aws_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    manifest_path = out / "run_manifest.json"
    if manifest_path.exists() and out.resolve() == ARTIFACTS.resolve():
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        existing.append(summary)
        manifest_path.write_text(
            json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Additional pre-registered E4: AWS KMS/S3 migration at 1,000 records")
    parser.add_argument("--dry-run", action="store_true", help="print request counts and cost estimate only")
    parser.add_argument("--max-usd", type=float, default=DEFAULT_MAX_USD)
    parser.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument("--allow-dirty", action="store_true")
    parser.add_argument(
        "--state",
        type=Path,
        default=None,
        help="checkpoint file outside the repository; enables resumable runs",
    )
    parser.add_argument(
        "--budget-seconds",
        type=float,
        default=None,
        help="soft wall-clock budget per invocation; pause at a record boundary",
    )
    args = parser.parse_args()
    if args.dry_run:
        plan = build_plan()
        _print_estimate(plan, estimate(plan))
        return 0
    summary = run(
        args.out.resolve(),
        args.max_usd,
        args.yes,
        args.allow_dirty,
        state_path=args.state,
        budget_seconds=args.budget_seconds,
    )
    if summary is None:
        return 3
    print(json.dumps({"run_id": summary["run_id"], "artifacts": summary["artifacts"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
