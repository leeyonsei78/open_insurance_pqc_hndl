"""Real AWS KMS and S3 envelope-migration benchmark for PQC HNDL validation.

Measures:
1. AWS KMS API latency in the target region (GenerateDataKey, Encrypt, Decrypt, ReEncrypt).
2. AWS S3 object-storage migration modes across 4 KiB, 256 KiB, and 4 MiB payloads:
   - full_payload_rotation: GetObject(payload) + AES-GCM re-encrypt + KMS ReEncrypt + PutObject(payload)
   - sidecar_dek_rewrap:    GetObject(1 KiB .dek) + KMS ReEncrypt + PutObject(1 KiB .dek)
   - metadata_copy_rewrap:  HeadObject + KMS ReEncrypt + CopyObject(MetadataDirective='REPLACE')

Credentials are read from AWS_PQC_ACCESS_KEY_ID / AWS_PQC_SECRET_ACCESS_KEY
(or standard AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY). No secrets or account
identifiers are written to any output artifact.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import secrets
import statistics
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
import botocore
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"

DEFAULT_REGION = "ap-northeast-2"
DEFAULT_KMS_WARMUP = 10
DEFAULT_KMS_CALLS = 100
DEFAULT_S3_WARMUP = 3
DEFAULT_S3_TRIALS = 20
PAYLOAD_SIZES = [4096, 262144, 4194304]  # 4 KiB, 256 KiB, 4 MiB
SIDECAR_DEK_BYTES = 1024  # 1 KiB serialized PQC/hybrid wrapped-DEK envelope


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


def _percentile(ordered: list[float], p: float) -> float:
    pos = (len(ordered) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _summarize_ms(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    return {
        "n": len(values),
        "mean_ms": round(statistics.fmean(values), 3),
        "stddev_ms": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
        "p50_ms": round(_percentile(ordered, 0.50), 3),
        "p95_ms": round(_percentile(ordered, 0.95), 3),
        "p99_ms": round(_percentile(ordered, 0.99), 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
    }


def _make_clients(region: str) -> tuple[Any, Any, Any]:
    ak = os.environ.get("AWS_PQC_ACCESS_KEY_ID") or os.environ.get("AWS_ACCESS_KEY_ID")
    sk = os.environ.get("AWS_PQC_SECRET_ACCESS_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY")
    session_kwargs: dict[str, Any] = {"region_name": region}
    if ak and sk:
        session_kwargs["aws_access_key_id"] = ak
        session_kwargs["aws_secret_access_key"] = sk
    session = boto3.Session(**session_kwargs)
    return session.client("kms"), session.client("s3"), session.client("sts")


def _bench_kms(
    kms: Any,
    src_key_id: str,
    dst_key_id: str,
    warmup: int,
    n_calls: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    dek_plain = secrets.token_bytes(32)
    raw_rows: list[dict[str, Any]] = []
    summary_rows: list[dict[str, Any]] = []

    # Prepare initial ciphertext for Decrypt and ReEncrypt
    enc_resp = kms.encrypt(KeyId=src_key_id, Plaintext=dek_plain)
    src_blob = enc_resp["CiphertextBlob"]

    ops = ["GenerateDataKey", "Encrypt", "Decrypt", "ReEncrypt"]
    for op in ops:
        # Warmup
        for _ in range(warmup):
            if op == "GenerateDataKey":
                kms.generate_data_key(KeyId=src_key_id, KeySpec="AES_256")
            elif op == "Encrypt":
                kms.encrypt(KeyId=src_key_id, Plaintext=dek_plain)
            elif op == "Decrypt":
                kms.decrypt(CiphertextBlob=src_blob)
            elif op == "ReEncrypt":
                kms.re_encrypt(CiphertextBlob=src_blob, DestinationKeyId=dst_key_id)

        latencies: list[float] = []
        for idx in range(n_calls):
            t0 = time.perf_counter_ns()
            if op == "GenerateDataKey":
                resp = kms.generate_data_key(KeyId=src_key_id, KeySpec="AES_256")
            elif op == "Encrypt":
                resp = kms.encrypt(KeyId=src_key_id, Plaintext=dek_plain)
            elif op == "Decrypt":
                resp = kms.decrypt(CiphertextBlob=src_blob)
            elif op == "ReEncrypt":
                resp = kms.re_encrypt(CiphertextBlob=src_blob, DestinationKeyId=dst_key_id)
            dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            status = resp.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            latencies.append(dt_ms)
            raw_rows.append(
                {
                    "operation": op,
                    "trial_idx": idx,
                    "latency_ms": round(dt_ms, 3),
                    "http_status": status,
                    "timestamp_utc": _utc_now(),
                }
            )

        stats = _summarize_ms(latencies)
        stats["operation"] = op
        stats["warmup"] = warmup
        summary_rows.append(stats)

    return raw_rows, summary_rows


def _bench_s3_migration(
    kms: Any,
    s3: Any,
    bucket: str,
    src_key_id: str,
    dst_key_id: str,
    warmup: int,
    n_trials: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw_rows: list[dict[str, Any]] = []
    summary_rows: list[dict[str, Any]] = []

    dek_bytes = secrets.token_bytes(32)
    wrapped_src = kms.encrypt(KeyId=src_key_id, Plaintext=dek_bytes)["CiphertextBlob"]
    wrapped_src_b64 = base64.b64encode(wrapped_src).decode("ascii")
    sidecar_blob = wrapped_src + b"\x00" * max(0, SIDECAR_DEK_BYTES - len(wrapped_src))

    for size_bytes in PAYLOAD_SIZES:
        plaintext = secrets.token_bytes(size_bytes)
        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(dek_bytes)
        ciphertext = nonce + aesgcm.encrypt(nonce, plaintext, b"synthetic-record")

        payload_key = f"bench/payload-{size_bytes}.bin"
        sidecar_key = f"bench/payload-{size_bytes}.dek"
        meta_key = f"bench/meta-{size_bytes}.bin"

        s3.put_object(Bucket=bucket, Key=payload_key, Body=ciphertext)
        s3.put_object(Bucket=bucket, Key=sidecar_key, Body=sidecar_blob)
        s3.put_object(
            Bucket=bucket,
            Key=meta_key,
            Body=ciphertext,
            Metadata={"wrapped-dek": wrapped_src_b64, "suite": "ml-kem-768-hybrid"},
        )

        modes = ["full_payload_rotation", "sidecar_dek_rewrap", "metadata_copy_rewrap"]
        for mode in modes:
            totals: list[float] = []
            gets: list[float] = []
            kmss: list[float] = []
            cryptos: list[float] = []
            puts: list[float] = []

            for trial_idx in range(-warmup, n_trials):
                t_start = time.perf_counter_ns()
                crypto_ms = 0.0

                if mode == "full_payload_rotation":
                    t0 = time.perf_counter_ns()
                    obj = s3.get_object(Bucket=bucket, Key=payload_key)
                    downloaded = obj["Body"].read()
                    get_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    t0 = time.perf_counter_ns()
                    _ = kms.decrypt(CiphertextBlob=wrapped_src)
                    new_dek_resp = kms.generate_data_key(KeyId=dst_key_id, KeySpec="AES_256")
                    kms_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    t0 = time.perf_counter_ns()
                    pt = AESGCM(dek_bytes).decrypt(downloaded[:12], downloaded[12:], b"synthetic-record")
                    new_nonce = secrets.token_bytes(12)
                    new_ct = new_nonce + AESGCM(new_dek_resp["Plaintext"]).encrypt(
                        new_nonce, pt, b"synthetic-record"
                    )
                    crypto_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    t0 = time.perf_counter_ns()
                    s3.put_object(Bucket=bucket, Key=payload_key, Body=new_ct)
                    put_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    # Restore original ciphertext so next trial decrypts cleanly with dek_bytes
                    s3.put_object(Bucket=bucket, Key=payload_key, Body=ciphertext)

                elif mode == "sidecar_dek_rewrap":
                    t0 = time.perf_counter_ns()
                    obj = s3.get_object(Bucket=bucket, Key=sidecar_key)
                    _ = obj["Body"].read()
                    get_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    t0 = time.perf_counter_ns()
                    re_resp = kms.re_encrypt(CiphertextBlob=wrapped_src, DestinationKeyId=dst_key_id)
                    kms_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    new_blob = re_resp["CiphertextBlob"]
                    new_sidecar = new_blob + b"\x00" * max(0, SIDECAR_DEK_BYTES - len(new_blob))

                    t0 = time.perf_counter_ns()
                    s3.put_object(Bucket=bucket, Key=sidecar_key, Body=new_sidecar)
                    put_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                elif mode == "metadata_copy_rewrap":
                    t0 = time.perf_counter_ns()
                    _ = s3.head_object(Bucket=bucket, Key=meta_key)
                    get_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    t0 = time.perf_counter_ns()
                    re_resp = kms.re_encrypt(CiphertextBlob=wrapped_src, DestinationKeyId=dst_key_id)
                    kms_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                    new_b64 = base64.b64encode(re_resp["CiphertextBlob"]).decode("ascii")
                    t0 = time.perf_counter_ns()
                    s3.copy_object(
                        Bucket=bucket,
                        Key=meta_key,
                        CopySource={"Bucket": bucket, "Key": meta_key},
                        Metadata={"wrapped-dek": new_b64, "suite": "ml-kem-768-hybrid"},
                        MetadataDirective="REPLACE",
                    )
                    put_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                total_ms = get_ms + kms_ms + crypto_ms + put_ms
                if trial_idx >= 0:
                    totals.append(total_ms)
                    gets.append(get_ms)
                    kmss.append(kms_ms)
                    cryptos.append(crypto_ms)
                    puts.append(put_ms)
                    raw_rows.append(
                        {
                            "payload_bytes": size_bytes,
                            "mode": mode,
                            "trial_idx": trial_idx,
                            "total_ms": round(total_ms, 3),
                            "get_or_head_ms": round(get_ms, 3),
                            "kms_ms": round(kms_ms, 3),
                            "crypto_ms": round(crypto_ms, 3),
                            "put_or_copy_ms": round(put_ms, 3),
                            "timestamp_utc": _utc_now(),
                        }
                    )

            stats = _summarize_ms(totals)
            p50_sec = stats["p50_ms"] / 1000.0
            summary_rows.append(
                {
                    "payload_bytes": size_bytes,
                    "mode": mode,
                    "warmup": warmup,
                    **stats,
                    "get_or_head_p50_ms": round(_percentile(sorted(gets), 0.50), 3),
                    "kms_p50_ms": round(_percentile(sorted(kmss), 0.50), 3),
                    "crypto_p50_ms": round(_percentile(sorted(cryptos), 0.50), 3),
                    "put_or_copy_p50_ms": round(_percentile(sorted(puts), 0.50), 3),
                    "logical_throughput_mib_s_p50": round(
                        (size_bytes / (1024.0**2)) / p50_sec, 4
                    )
                    if p50_sec > 0
                    else 0.0,
                }
            )

    return raw_rows, summary_rows


def _write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> str:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> str:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="AWS KMS + S3 real-cloud benchmark")
    parser.add_argument("--region", default=DEFAULT_REGION)
    parser.add_argument("--kms-warmup", type=int, default=DEFAULT_KMS_WARMUP)
    parser.add_argument("--kms-calls", type=int, default=DEFAULT_KMS_CALLS)
    parser.add_argument("--s3-warmup", type=int, default=DEFAULT_S3_WARMUP)
    parser.add_argument("--s3-trials", type=int, default=DEFAULT_S3_TRIALS)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.dry_run:
        print(
            json.dumps(
                {
                    "region": args.region,
                    "kms_warmup": args.kms_warmup,
                    "kms_calls": args.kms_calls,
                    "s3_warmup": args.s3_warmup,
                    "s3_trials": args.s3_trials,
                    "payload_sizes": PAYLOAD_SIZES,
                },
                indent=2,
            )
        )
        return

    started_at = _utc_now()
    git_commit, dirty = _git_snapshot()
    kms, s3, sts = _make_clients(args.region)
    ident = sts.get_caller_identity()
    account_id = ident["Account"]
    caller_arn = ident["Arn"]
    key_policy = json.dumps(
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
                        "kms:GenerateDataKey*",
                        "kms:ScheduleKeyDeletion",
                        "kms:PutKeyPolicy",
                    ],
                    "Resource": "*",
                },
            ],
        }
    )

    bucket = f"pqc-hndl-bench-{uuid.uuid4().hex[:12]}"
    src_key_id: str | None = None
    dst_key_id: str | None = None
    cleanup_status: dict[str, Any] = {}

    try:
        # Provision temporary KMS keys and S3 bucket
        src_key_id = kms.create_key(
            Description="Temporary source key for pqc-hndl-bench (scheduled for immediate deletion)",
            KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT",
            Policy=key_policy,
        )["KeyMetadata"]["KeyId"]
        dst_key_id = kms.create_key(
            Description="Temporary dest key for pqc-hndl-bench (scheduled for immediate deletion)",
            KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT",
            Policy=key_policy,
        )["KeyMetadata"]["KeyId"]

        if args.region == "us-east-1":
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": args.region},
            )

        kms_raw, kms_summary = _bench_kms(
            kms, src_key_id, dst_key_id, args.kms_warmup, args.kms_calls
        )
        s3_raw, s3_summary = _bench_s3_migration(
            kms, s3, bucket, src_key_id, dst_key_id, args.s3_warmup, args.s3_trials
        )
    finally:
        # Cleanup S3 bucket and schedule KMS key deletion (minimum 7-day window)
        try:
            paginator = s3.get_paginator("list_objects_v2")
            objs = []
            for page in paginator.paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    objs.append({"Key": item["Key"]})
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
            s3.delete_bucket(Bucket=bucket)
            cleanup_status["s3_bucket_deleted"] = True
        except Exception as exc:
            cleanup_status["s3_bucket_deleted"] = f"error:{type(exc).__name__}"

        for label, kid in [("src_key_scheduled_deletion", src_key_id), ("dst_key_scheduled_deletion", dst_key_id)]:
            if kid:
                try:
                    kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
                    cleanup_status[label] = "scheduled_7d"
                except Exception as exc:
                    cleanup_status[label] = f"error:{type(exc).__name__}"

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    kms_raw_path = ARTIFACTS / "aws_kms_raw.jsonl"
    kms_csv_path = ARTIFACTS / "aws_kms_latency.csv"
    s3_raw_path = ARTIFACTS / "aws_s3_raw.jsonl"
    s3_csv_path = ARTIFACTS / "aws_s3_migration.csv"
    manifest_path = ARTIFACTS / "aws_bench_manifest.json"
    sums_path = ARTIFACTS / "SHA256SUMS_aws"

    kms_raw_sha = _write_jsonl(kms_raw_path, kms_raw)
    kms_csv_sha = _write_csv(
        kms_csv_path,
        kms_summary,
        ["operation", "warmup", "n", "mean_ms", "stddev_ms", "p50_ms", "p95_ms", "p99_ms", "min_ms", "max_ms"],
    )
    s3_raw_sha = _write_jsonl(s3_raw_path, s3_raw)
    s3_csv_sha = _write_csv(
        s3_csv_path,
        s3_summary,
        [
            "payload_bytes",
            "mode",
            "warmup",
            "n",
            "mean_ms",
            "stddev_ms",
            "p50_ms",
            "p95_ms",
            "p99_ms",
            "min_ms",
            "max_ms",
            "get_or_head_p50_ms",
            "kms_p50_ms",
            "crypto_p50_ms",
            "put_or_copy_p50_ms",
            "logical_throughput_mib_s_p50",
        ],
    )

    finished_at = _utc_now()
    manifest = {
        "run_id": f"{finished_at.replace(':', '').replace('-', '')[:15]}Z-AWS-KMS-S3-{args.region}",
        "git_commit": git_commit,
        "dirty": dirty,
        "command": (
            f"python3 crypto/aws_bench.py --region {args.region} "
            f"--kms-warmup {args.kms_warmup} --kms-calls {args.kms_calls} "
            f"--s3-warmup {args.s3_warmup} --s3-trials {args.s3_trials}"
        ),
        "python": platform.python_version(),
        "boto3": importlib.metadata.version("boto3"),
        "botocore": importlib.metadata.version("botocore"),
        "cryptography": importlib.metadata.version("cryptography"),
        "region": args.region,
        "host": {
            "os": platform.platform(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "kms_warmup": args.kms_warmup,
            "kms_calls": args.kms_calls,
            "s3_warmup": args.s3_warmup,
            "s3_trials": args.s3_trials,
            "payload_sizes_bytes": PAYLOAD_SIZES,
            "sidecar_dek_bytes": SIDECAR_DEK_BYTES,
        },
        "cleanup": cleanup_status,
        "started_at": started_at,
        "finished_at": finished_at,
        "artifacts": {
            "aws_kms_raw": "paper/artifacts/aws_kms_raw.jsonl",
            "aws_kms_raw_sha256": kms_raw_sha,
            "aws_kms_latency": "paper/artifacts/aws_kms_latency.csv",
            "aws_kms_latency_sha256": kms_csv_sha,
            "aws_s3_raw": "paper/artifacts/aws_s3_raw.jsonl",
            "aws_s3_raw_sha256": s3_raw_sha,
            "aws_s3_migration": "paper/artifacts/aws_s3_migration.csv",
            "aws_s3_migration_sha256": s3_csv_sha,
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

    sums_lines = [
        f"{kms_raw_sha}  aws_kms_raw.jsonl",
        f"{kms_csv_sha}  aws_kms_latency.csv",
        f"{s3_raw_sha}  aws_s3_raw.jsonl",
        f"{s3_csv_sha}  aws_s3_migration.csv",
        f"{manifest_sha}  aws_bench_manifest.json",
    ]
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "cleanup": cleanup_status, "kms": kms_summary, "s3": s3_summary}, indent=2))


if __name__ == "__main__":
    main()
