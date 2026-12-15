"""Integrated off-chain (AWS KMS + S3) and on-chain (local Anvil) E2E benchmark.

For each synthetic insurance record the runner measures, in one wall-clock
window, the migration of the record from a source KMS key to a target KMS key:

1. off-chain: S3 ``GetObject`` of the 1 KiB ``.dek`` sidecar envelope,
   AWS KMS ``ReEncrypt`` of the wrapped DEK, and S3 ``PutObject`` of the
   re-wrapped sidecar;
2. commitment derivation: HMAC-SHA256(salt, re-wrapped sidecar envelope),
   which is the value written on chain (the payload SHA-256 is measured
   separately and is *not* part of the E2E total);
3. on-chain: a signed ``recordMigration`` transaction submitted to a local
   Foundry Anvil ``EncryptedPolicyRegistry`` over JSON-RPC, decomposed into
   client-side build+sign (``cast mktx``), RPC submission
   (``eth_sendRawTransaction``), and receipt confirmation.

Records are registered on chain first (``register``) with an HMAC ciphertext
commitment computed off chain. Two warm-up records are migrated and excluded.
Everything is synthesized: no real insurance record, identifier, or key is used.

Credentials are read from AWS_PQC_ACCESS_KEY_ID / AWS_PQC_SECRET_ACCESS_KEY
(or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY). No secret and no account
identifier is written to any artifact. Temporary KMS keys and the temporary S3
bucket are provisioned by this script and cleaned up in a ``finally`` block.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.metadata
import json
import os
import platform
import secrets
import socket
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = REPO_ROOT / "contracts"
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"

DEFAULT_REGION = "ap-northeast-2"
DEFAULT_WARMUP_RECORDS = 2
DEFAULT_MEASURED_RECORDS = 10
DEFAULT_PAYLOAD_BYTES = 262144  # 256 KiB synthetic insurance record
SIDECAR_BYTES = 1024  # 1 KiB serialized wrapped-DEK envelope
SIDECAR_MAGIC = b"PQC-HNDL/1\x00\x00\x00\x00\x00\x00"
SIDECAR_HEADER = len(SIDECAR_MAGIC) + 4  # magic + uint32 wrapped length

ANVIL_PRIVATE_KEY = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
REGISTRY_ARTIFACT = (
    CONTRACTS / "out" / "EncryptedPolicyRegistry.sol" / "EncryptedPolicyRegistry.json"
)

KEM_SUITE_MLKEM768_HYBRID = 1
RETENTION_CLASS_YEARS = 30
RETENTION_SECONDS = 30 * 365 * 86400
STATE_MIGRATED = 2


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


def _tool_version(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    first = (result.stdout or result.stderr).strip().splitlines()
    return first[0].strip() if first else "unknown"


def _solc_metadata() -> dict[str, Any]:
    artifact = json.loads(REGISTRY_ARTIFACT.read_text(encoding="utf-8"))
    metadata = artifact.get("metadata", {})
    return {
        "version": metadata.get("compiler", {}).get("version", "unknown"),
        "optimizer": metadata.get("settings", {}).get("optimizer", {}),
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run(command: list[str], *, cwd: Path = REPO_ROOT, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=180,
    )
    if check and result.returncode != 0:
        # Never echo a command: the command line carries the Anvil private key.
        raise RuntimeError(f"local command failed: {command[0]}")
    return result


def _percentile(ordered: list[float], p: float) -> float:
    pos = (len(ordered) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _summarize(values: list[float]) -> dict[str, Any]:
    ordered = sorted(values)
    return {
        "n": len(values),
        "mean": round(statistics.fmean(values), 3),
        "stddev": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
        "p50": round(_percentile(ordered, 0.50), 3),
        "p95": round(_percentile(ordered, 0.95), 3),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
    }


def _word(value: int) -> str:
    return f"0x{value:064x}"


class AnvilChain:
    """Local Anvil node plus the JSON-RPC helpers used by the benchmark."""

    def __init__(self) -> None:
        self.port = _free_port()
        self.rpc = f"http://127.0.0.1:{self.port}"
        self.process: subprocess.Popen[str] | None = None
        self.address: str | None = None
        self._session = requests.Session()
        self._rpc_id = 0

    def start(self) -> None:
        self.process = subprocess.Popen(
            ["anvil", "--silent", "--port", str(self.port), "--chain-id", "31337"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        for _ in range(60):
            result = _run(["cast", "block-number", "--rpc-url", self.rpc], check=False)
            if result.returncode == 0:
                return
            time.sleep(0.2)
        raise RuntimeError("Anvil did not become ready")

    def deploy_registry(self) -> str:
        artifact = json.loads(REGISTRY_ARTIFACT.read_text(encoding="utf-8"))
        bytecode = artifact["bytecode"]["object"]
        result = _run(
            [
                "cast",
                "send",
                "--json",
                "--rpc-url",
                self.rpc,
                "--private-key",
                ANVIL_PRIVATE_KEY,
                "--create",
                bytecode,
            ]
        )
        payload = json.loads(result.stdout)
        address = payload.get("contractAddress") or payload.get("contract_address")
        if not address:
            raise ValueError("registry deployment returned no contract address")
        self.address = str(address)
        return self.address

    def rpc_call(self, method: str, params: list[Any]) -> Any:
        self._rpc_id += 1
        response = self._session.post(
            self.rpc,
            json={"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params},
            timeout=30,
        )
        payload = response.json()
        if "error" in payload:
            raise RuntimeError(f"rpc error on {method}: {payload['error'].get('code')}")
        return payload.get("result")

    def sign_record_migration(self, policy_id: str, wrapped_hash: str) -> str:
        result = _run(
            [
                "cast",
                "mktx",
                "--json",
                "--rpc-url",
                self.rpc,
                "--private-key",
                ANVIL_PRIVATE_KEY,
                self.address or "",
                "recordMigration(bytes32,bytes32,uint8)",
                policy_id,
                wrapped_hash,
                str(KEM_SUITE_MLKEM768_HYBRID),
            ]
        )
        payload = json.loads(result.stdout)
        return str(payload["data"])

    def send_raw(self, raw_tx: str) -> str:
        return str(self.rpc_call("eth_sendRawTransaction", [raw_tx]))

    def receipt(self, tx_hash: str) -> dict[str, Any] | None:
        return self.rpc_call("eth_getTransactionReceipt", [tx_hash])

    def await_receipt(self, tx_hash: str, timeout_s: float = 30.0) -> dict[str, Any]:
        deadline = time.perf_counter() + timeout_s
        while time.perf_counter() < deadline:
            receipt = self.receipt(tx_hash)
            if receipt:
                return receipt
            time.sleep(0.001)
        raise TimeoutError("no receipt for recordMigration transaction")

    def call(self, signature: str, *arguments: object) -> str:
        result = _run(
            [
                "cast",
                "call",
                "--rpc-url",
                self.rpc,
                self.address or "",
                signature,
                *[str(argument) for argument in arguments],
            ]
        )
        return result.stdout.strip()

    def stop(self) -> None:
        if not self.process:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)


def _make_clients(region: str) -> tuple[Any, Any, Any]:
    ak = os.environ.get("AWS_PQC_ACCESS_KEY_ID") or os.environ.get("AWS_ACCESS_KEY_ID")
    sk = os.environ.get("AWS_PQC_SECRET_ACCESS_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY")
    kwargs: dict[str, Any] = {"region_name": region}
    if ak and sk:
        kwargs["aws_access_key_id"] = ak
        kwargs["aws_secret_access_key"] = sk
    session = boto3.Session(**kwargs)
    return session.client("sts"), session.client("kms"), session.client("s3")


def _key_policy(caller_arn: str) -> str:
    # The caller ARN contains the account id, so it is used in-memory only and
    # is never written to an artifact.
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
                        "kms:GenerateDataKey*",
                        "kms:ScheduleKeyDeletion",
                        "kms:PutKeyPolicy",
                    ],
                    "Resource": "*",
                },
            ],
        }
    )


def _build_sidecar(wrapped_len: int) -> int:
    """Sidecar envelope size: magic, uint32 length, wrapped DEK, zero padding."""

    return max(SIDECAR_BYTES, SIDECAR_HEADER + wrapped_len)


def _serialize_sidecar(wrapped: bytes) -> bytes:
    import struct

    header = SIDECAR_MAGIC + struct.pack(">I", len(wrapped))
    body = header + wrapped
    target = _build_sidecar(len(wrapped))
    return body + b"\x00" * (target - len(body))


def _parse_sidecar(blob: bytes) -> bytes:
    import struct

    magic = blob[: len(SIDECAR_MAGIC)]
    if magic != SIDECAR_MAGIC:
        raise ValueError("sidecar envelope magic mismatch")
    (length,) = struct.unpack(">I", blob[len(SIDECAR_MAGIC) : SIDECAR_HEADER])
    wrapped = blob[SIDECAR_HEADER : SIDECAR_HEADER + length]
    if len(wrapped) != length:
        raise ValueError("sidecar envelope is truncated")
    return wrapped


def _register_record(
    chain: AnvilChain,
    policy_id: str,
    commitment: str,
    expires_at: int,
    legal_hold: bool = False,
) -> dict[str, Any]:
    result = _run(
        [
            "cast",
            "send",
            "--json",
            "--rpc-url",
            chain.rpc,
            "--private-key",
            ANVIL_PRIVATE_KEY,
            chain.address or "",
            "register(bytes32,bytes32,uint64,uint16,uint8,bool)",
            policy_id,
            commitment,
            str(expires_at),
            str(RETENTION_CLASS_YEARS),
            str(KEM_SUITE_MLKEM768_HYBRID),
            "true" if legal_hold else "false",
        ]
    )
    receipt = json.loads(result.stdout)
    return {
        "status": receipt.get("status"),
        "gas_used": int(receipt.get("gasUsed", "0x0"), 16),
        "block_number": int(receipt.get("blockNumber", "0x0"), 16),
    }


def _migrate_and_measure(
    record: dict[str, Any],
    chain: AnvilChain,
    kms: Any,
    s3: Any,
    bucket: str,
) -> dict[str, Any]:
    """One integrated E2E migration, timed end to end."""

    policy_id = record["policy_id"]
    sidecar_key = record["sidecar_key"]
    salt = record["salt"]

    t_e2e = time.perf_counter_ns()

    t0 = time.perf_counter_ns()
    body = s3.get_object(Bucket=bucket, Key=sidecar_key)["Body"].read()
    wrapped_src = _parse_sidecar(body)
    get_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    t0 = time.perf_counter_ns()
    re_wrapped = kms.re_encrypt(CiphertextBlob=wrapped_src, DestinationKeyId=record["dst_key_id"])[
        "CiphertextBlob"
    ]
    kms_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    sidecar_new = _serialize_sidecar(re_wrapped)

    t0 = time.perf_counter_ns()
    s3.put_object(Bucket=bucket, Key=sidecar_key, Body=sidecar_new)
    put_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    offchain_ms = get_ms + kms_ms + put_ms

    t0 = time.perf_counter_ns()
    wrapped_hash_bytes = hmac.new(salt, sidecar_new, hashlib.sha256).digest()
    hmac_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    wrapped_hash = "0x" + wrapped_hash_bytes.hex()

    # Optional payload integrity re-derivation; recorded but excluded from E2E.
    t0 = time.perf_counter_ns()
    payload_digest = hashlib.sha256(record["ciphertext"]).hexdigest()
    sha256_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    t0 = time.perf_counter_ns()
    raw_tx = chain.sign_record_migration(policy_id, wrapped_hash)
    sign_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    t0 = time.perf_counter_ns()
    tx_hash = chain.send_raw(raw_tx)
    send_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    t0 = time.perf_counter_ns()
    receipt = chain.await_receipt(tx_hash)
    confirm_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    onchain_ms = sign_ms + send_ms + confirm_ms
    total_e2e_ms = (time.perf_counter_ns() - t_e2e) / 1_000_000.0

    gas_used = int(receipt.get("gasUsed", "0x0"), 16)
    status = int(receipt.get("status", "0x0"), 16)

    return {
        "record_idx": record["record_idx"],
        "phase": record["phase"],
        "policy_id": policy_id,
        "payload_bytes": len(record["ciphertext"]),
        "sidecar_bytes": len(sidecar_new),
        "get_ms": round(get_ms, 3),
        "kms_reencrypt_ms": round(kms_ms, 3),
        "put_ms": round(put_ms, 3),
        "offchain_ms": round(offchain_ms, 3),
        "hmac_commit_ms": round(hmac_ms, 3),
        "sha256_payload_ms": round(sha256_ms, 3),
        "ontx_sign_ms": round(sign_ms, 3),
        "ontx_send_ms": round(send_ms, 3),
        "ontx_confirm_ms": round(confirm_ms, 3),
        "onchain_ms": round(onchain_ms, 3),
        "total_e2e_ms": round(total_e2e_ms, 3),
        "gas_used": gas_used,
        "tx_status": status,
        "tx_hash": tx_hash,
        "block_number": int(receipt.get("blockNumber", "0x0"), 16),
        "wrapped_dek_hash": wrapped_hash,
        "payload_sha256": payload_digest,
        "timestamp_utc": _utc_now(),
        "_wrapped_reencrypted": re_wrapped,
        "_dek": record["dek"],
    }


def _verify_record(
    row: dict[str, Any],
    chain: AnvilChain,
    kms: Any,
    s3: Any,
    bucket: str,
    payload_key: str,
    plaintext_sha256: str,
    dst_key_id: str,
) -> dict[str, Any]:
    """Post-run verification (outside all measured windows)."""

    policy_id = row["policy_id"]
    state = chain.call("stateOf(bytes32)(uint8)", _word(int(policy_id, 16)))
    stored_hash = chain.call("wrappedDekHashOf(bytes32)(bytes32)", _word(int(policy_id, 16)))
    decrypt_ok = False
    payload_ok = False
    plain_dek: bytes | None = None
    try:
        plain_dek = kms.decrypt(KeyId=dst_key_id, CiphertextBlob=row["_wrapped_reencrypted"])[
            "Plaintext"
        ]
        decrypt_ok = plain_dek == row["_dek"]
    except Exception:  # noqa: BLE001
        decrypt_ok = False
    if decrypt_ok and plain_dek is not None:
        try:
            envelope = s3.get_object(Bucket=bucket, Key=payload_key)["Body"].read()
            plaintext = AESGCM(plain_dek).decrypt(envelope[:12], envelope[12:], policy_id.encode())
            payload_ok = hashlib.sha256(plaintext).hexdigest() == plaintext_sha256
        except Exception:  # noqa: BLE001
            payload_ok = False
    return {
        "record_idx": row["record_idx"],
        "onchain_state": int(state.splitlines()[0], 0),
        "state_is_migrated": int(state.splitlines()[0], 0) == STATE_MIGRATED,
        "wrapped_hash_matches": stored_hash.lower() == row["wrapped_dek_hash"].lower(),
        "rewrapped_dek_decrypts_to_original": decrypt_ok,
        "payload_decrypts_after_migration": payload_ok,
    }


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> str:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> str:
    import csv

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _summary_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    total_mean = statistics.fmean([row["total_e2e_ms"] for row in rows])
    metrics = [
        ("total_e2e", "ms", "total_e2e_ms", True),
        ("offchain_aws", "ms", "offchain_ms", True),
        ("offchain_s3_get", "ms", "get_ms", True),
        ("offchain_kms_reencrypt", "ms", "kms_reencrypt_ms", True),
        ("offchain_s3_put", "ms", "put_ms", True),
        ("commitment_hmac", "ms", "hmac_commit_ms", True),
        ("onchain_evm", "ms", "onchain_ms", True),
        ("onchain_client_sign", "ms", "ontx_sign_ms", True),
        ("onchain_rpc_send", "ms", "ontx_send_ms", True),
        ("onchain_receipt_confirm", "ms", "ontx_confirm_ms", True),
        ("payload_sha256_offwindow", "ms", "sha256_payload_ms", False),
    ]
    summary: list[dict[str, Any]] = []
    for name, unit, column, share in metrics:
        stats = _summarize([row[column] for row in rows])
        summary.append(
            {
                "metric": name,
                "unit": unit,
                "n": stats["n"],
                "mean": stats["mean"],
                "stddev": stats["stddev"],
                "p50": stats["p50"],
                "p95": stats["p95"],
                "min": stats["min"],
                "max": stats["max"],
                "share_pct_of_mean_e2e": round(100.0 * stats["mean"] / total_mean, 2) if share else "",
                "included_in_e2e": "yes" if share else "no",
            }
        )
    gas = _summarize([float(row["gas_used"]) for row in rows])
    summary.append(
        {
            "metric": "onchain_record_migration_gas",
            "unit": "gas",
            "n": gas["n"],
            "mean": gas["mean"],
            "stddev": gas["stddev"],
            "p50": gas["p50"],
            "p95": gas["p95"],
            "min": gas["min"],
            "max": gas["max"],
            "share_pct_of_mean_e2e": "",
            "included_in_e2e": "yes",
        }
    )
    return summary


def run(
    *,
    region: str = DEFAULT_REGION,
    warmup: int = DEFAULT_WARMUP_RECORDS,
    measured: int = DEFAULT_MEASURED_RECORDS,
    payload_bytes: int = DEFAULT_PAYLOAD_BYTES,
    out: Path = ARTIFACTS,
    allow_dirty: bool = False,
) -> dict[str, Any]:
    commit, dirty = _git_snapshot()
    if dirty and not allow_dirty:
        raise RuntimeError("E2E measurements require a clean Git worktree")

    started_at = _utc_now()
    _run(["forge", "build"], cwd=CONTRACTS)
    chain = AnvilChain()
    chain.start()
    chain.deploy_registry()

    sts, kms, s3 = _make_clients(region)
    caller_arn = sts.get_caller_identity()["Arn"]

    bucket = f"pqc-hndl-e2e-{secrets.token_hex(6)}"
    src_key_id: str | None = None
    dst_key_id: str | None = None
    cleanup: dict[str, Any] = {}
    tiers: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    verifications: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []

    try:
        policy_doc = _key_policy(caller_arn)
        src_key_id = kms.create_key(
            Description="Temporary E2E source key (pqc-hndl loopback benchmark; scheduled for deletion)",
            KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT",
            Policy=policy_doc,
        )["KeyMetadata"]["KeyId"]
        dst_key_id = kms.create_key(
            Description="Temporary E2E target key (pqc-hndl loopback benchmark; scheduled for deletion)",
            KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT",
            Policy=policy_doc,
        )["KeyMetadata"]["KeyId"]
        tiers.update(
            {
                "src_key_state_after_create": kms.describe_key(KeyId=src_key_id)["KeyMetadata"]["KeyState"],
                "dst_key_state_after_create": kms.describe_key(KeyId=dst_key_id)["KeyMetadata"]["KeyState"],
            }
        )

        if region == "us-east-1":
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(
                Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region}
            )

        expires_at = int(time.time()) + RETENTION_SECONDS
        total_records = warmup + measured
        for idx in range(total_records):
            phase = "warmup" if idx < warmup else "measured"
            policy_id = "0x" + hashlib.sha256(f"pqc-hndl-e2e-{idx}".encode()).hexdigest()
            plaintext = secrets.token_bytes(payload_bytes)
            dek = secrets.token_bytes(32)
            nonce = secrets.token_bytes(12)
            ciphertext = nonce + AESGCM(dek).encrypt(nonce, plaintext, policy_id.encode())
            wrapped = kms.encrypt(KeyId=src_key_id, Plaintext=dek)["CiphertextBlob"]
            sidecar_key = f"e2e/record-{idx:02d}.dek"
            payload_key = f"e2e/record-{idx:02d}.bin"
            s3.put_object(Bucket=bucket, Key=sidecar_key, Body=_serialize_sidecar(wrapped))
            s3.put_object(Bucket=bucket, Key=payload_key, Body=ciphertext)

            salt = secrets.token_bytes(32)
            commitment = "0x" + hmac.new(salt, ciphertext, hashlib.sha256).hexdigest()
            registration = _register_record(chain, policy_id, commitment, expires_at)

            records.append(
                {
                    "record_idx": idx,
                    "phase": phase,
                    "policy_id": policy_id,
                    "sidecar_key": sidecar_key,
                    "payload_key": payload_key,
                    "dst_key_id": dst_key_id,
                    "salt": salt,
                    "dek": dek,
                    "ciphertext": ciphertext,
                    "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
                    "register_gas": registration["gas_used"],
                    "register_status": registration["status"],
                }
            )

        for record in records:
            row = _migrate_and_measure(record, chain, kms, s3, bucket)
            if record["phase"] == "measured":
                verification = _verify_record(
                    row,
                    chain,
                    kms,
                    s3,
                    bucket,
                    record["payload_key"],
                    record["plaintext_sha256"],
                    dst_key_id,
                )
                verifications.append(verification)
                rows.append({key: value for key, value in row.items() if not key.startswith("_")})

        register_gas = [record["register_gas"] for record in records if record["phase"] == "measured"]
        tiers.update(
            {
                "register_gas_measured_mean": round(statistics.fmean(register_gas), 1),
                "register_gas_measured_min": min(register_gas),
                "register_gas_measured_max": max(register_gas),
            }
        )
    finally:
        objects: list[dict[str, str]] = []
        try:
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    objects.append({"Key": item["Key"]})
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
            s3.delete_bucket(Bucket=bucket)
        except Exception as exc:  # noqa: BLE001
            cleanup["s3_bucket_deleted"] = f"error:{type(exc).__name__}"
        else:
            try:
                s3.head_bucket(Bucket=bucket)
                cleanup["s3_bucket_deleted"] = "still_present"
            except Exception:  # noqa: BLE001
                cleanup["s3_bucket_deleted"] = True

        cleanup["s3_objects_deleted"] = len(objects)

        for label, key_id in (("src", src_key_id), ("dst", dst_key_id)):
            if not key_id:
                continue
            try:
                kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                cleanup[f"kms_{label}_key_deletion"] = (
                    "scheduled_7d" if state == "PendingDeletion" else f"state:{state}"
                )
            except Exception as exc:  # noqa: BLE001
                cleanup[f"kms_{label}_key_deletion"] = f"error:{type(exc).__name__}"

        chain.stop()

    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    raw_path = out / "aws_anvil_e2e_raw.jsonl"
    summary_path = out / "aws_anvil_e2e_summary.csv"
    manifest_path = out / "aws_anvil_e2e_manifest.json"
    sums_path = out / "SHA256SUMS_e2e"

    raw_sha = _write_jsonl(raw_path, rows)
    summary = _summary_rows(rows)
    summary_sha = _write_csv(
        summary_path,
        summary,
        [
            "metric",
            "unit",
            "n",
            "mean",
            "stddev",
            "p50",
            "p95",
            "min",
            "max",
            "share_pct_of_mean_e2e",
            "included_in_e2e",
        ],
    )

    finished_at = _utc_now()
    manifest = {
        "run_id": f"{finished_at.replace(':', '').replace('-', '')[:15]}Z-AWS-ANVIL-E2E-{region}",
        "git_commit": commit,
        "dirty": dirty,
        "command": (
            f"python3 crypto/aws_anvil_e2e.py --region {region} --warmup {warmup} "
            f"--measured {measured} --payload-bytes {payload_bytes}"
        ),
        "python": platform.python_version(),
        "boto3": importlib.metadata.version("boto3"),
        "botocore": importlib.metadata.version("botocore"),
        "cryptography": importlib.metadata.version("cryptography"),
        "region": region,
        "host": {
            "os": platform.platform(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "tools": {
            "anvil": _tool_version(["anvil", "--version"]),
            "forge": _tool_version(["forge", "--version"]),
            "cast": _tool_version(["cast", "--version"]),
            "solc": _solc_metadata(),
            "chain_id": 31337,
            "contract": "EncryptedPolicyRegistry",
            "registry_address_source": "deployed fresh per run on a local Anvil chain",
            "register_function": "register(bytes32,bytes32,uint64,uint16,uint8,bool)",
            "migration_function": "recordMigration(bytes32,bytes32,uint8)",
            "onchain_client": "cast mktx (EIP-1559) + eth_sendRawTransaction + eth_getTransactionReceipt",
        },
        "params": {
            "warmup_records": warmup,
            "measured_records": measured,
            "payload_bytes": payload_bytes,
            "sidecar_bytes": SIDECAR_BYTES,
            "retention_class_years": RETENTION_CLASS_YEARS,
            "kem_suite": KEM_SUITE_MLKEM768_HYBRID,
            "migration_path": "sidecar_dek_rewrap",
            "e2e_total_formula": "offchain_ms + hmac_commit_ms + onchain_ms",
            "payload_sha256_in_e2e": False,
        },
        "s3_bucket": bucket,
        "cleanup": cleanup,
        "verification": {
            "records_verified": len(verifications),
            "all_state_migrated": all(v["state_is_migrated"] for v in verifications),
            "all_wrapped_hash_match": all(v["wrapped_hash_matches"] for v in verifications),
            "all_rewrapped_dek_decrypts": all(
                v["rewrapped_dek_decrypts_to_original"] for v in verifications
            ),
            "all_payload_decrypts_after_migration": all(
                v["payload_decrypts_after_migration"] for v in verifications
            ),
            "details": verifications,
        },
        "summary": {row["metric"]: {k: row[k] for k in ("mean", "stddev", "p50", "p95")} for row in summary},
        "started_at": started_at,
        "finished_at": finished_at,
        "artifacts": {
            "aws_anvil_e2e_raw": "paper/artifacts/aws_anvil_e2e_raw.jsonl",
            "aws_anvil_e2e_raw_sha256": raw_sha,
            "aws_anvil_e2e_summary": "paper/artifacts/aws_anvil_e2e_summary.csv",
            "aws_anvil_e2e_summary_sha256": summary_sha,
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    script_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    sums_path.write_text(
        "\n".join(
            [
                f"{raw_sha}  aws_anvil_e2e_raw.jsonl",
                f"{summary_sha}  aws_anvil_e2e_summary.csv",
                f"{manifest_sha}  aws_anvil_e2e_manifest.json",
                f"{script_sha}  ../../crypto/aws_anvil_e2e.py",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Integrated AWS KMS/S3 + Anvil E2E benchmark")
    parser.add_argument("--region", default=DEFAULT_REGION)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP_RECORDS)
    parser.add_argument("--measured", type=int, default=DEFAULT_MEASURED_RECORDS)
    parser.add_argument("--payload-bytes", type=int, default=DEFAULT_PAYLOAD_BYTES)
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument("--allow-dirty", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.dry_run:
        print(
            json.dumps(
                {
                    "region": args.region,
                    "warmup_records": args.warmup,
                    "measured_records": args.measured,
                    "payload_bytes": args.payload_bytes,
                    "sidecar_bytes": SIDECAR_BYTES,
                },
                indent=2,
            )
        )
        return 0

    manifest = run(
        region=args.region,
        warmup=args.warmup,
        measured=args.measured,
        payload_bytes=args.payload_bytes,
        out=args.out,
        allow_dirty=args.allow_dirty,
    )
    print(
        json.dumps(
            {
                "ok": True,
                "cleanup": manifest["cleanup"],
                "verification": {
                    key: value
                    for key, value in manifest["verification"].items()
                    if key != "details"
                },
                "summary": manifest["summary"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
