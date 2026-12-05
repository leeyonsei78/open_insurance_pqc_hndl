"""End-to-end synthetic envelope file benchmark for M1/M2 storage claims."""

from __future__ import annotations

import argparse
import csv
import importlib.metadata
import json
import os
import platform
import statistics
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .envelope import Envelope, open_envelope, rewrap, rotate, seal
from .kem import (
    AES_NONCE_BYTES,
    AAD,
    adapter_for_suite,
    available_mlkem_backends,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
N = 1000
WARMUP = 50
PAYLOAD_SIZES = (4_096, 262_144)
SUITES = (
    "rsa-3072-oaep",
    "ml-kem-768-native",
    "hybrid-x25519-ml-kem-768",
)
MAGIC = b"SENV1"
STRUCT_PREFIX = "!H"
STRUCT_LENGTH = "!I"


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


def _serialize(envelope: Envelope) -> tuple[bytes, int]:
    """Serialize an envelope and return its wrapped-DEK byte offset."""

    suite = envelope.suite.encode("utf-8")
    if len(suite) > 65535 or len(envelope.aad) > 65535:
        raise ValueError("envelope metadata is too large")
    if len(envelope.payload_nonce) != AES_NONCE_BYTES:
        raise ValueError("unexpected payload nonce length")
    prefix = (
        MAGIC
        + struct.pack(STRUCT_PREFIX, len(suite))
        + suite
        + struct.pack(STRUCT_PREFIX, len(envelope.aad))
        + envelope.aad
        + envelope.payload_nonce
        + struct.pack(STRUCT_LENGTH, len(envelope.wrapped_dek))
    )
    wrapped_offset = len(prefix)
    return prefix + envelope.wrapped_dek + envelope.payload_ciphertext, wrapped_offset


def _deserialize(data: bytes) -> tuple[Envelope, int]:
    cursor = 0
    if not data.startswith(MAGIC):
        raise ValueError("invalid synthetic envelope magic")
    cursor += len(MAGIC)
    suite_length = struct.unpack_from(STRUCT_PREFIX, data, cursor)[0]
    cursor += struct.calcsize(STRUCT_PREFIX)
    suite = data[cursor : cursor + suite_length].decode("utf-8")
    cursor += suite_length
    aad_length = struct.unpack_from(STRUCT_PREFIX, data, cursor)[0]
    cursor += struct.calcsize(STRUCT_PREFIX)
    aad = data[cursor : cursor + aad_length]
    cursor += aad_length
    payload_nonce = data[cursor : cursor + AES_NONCE_BYTES]
    cursor += AES_NONCE_BYTES
    wrapped_length = struct.unpack_from(STRUCT_LENGTH, data, cursor)[0]
    cursor += struct.calcsize(STRUCT_LENGTH)
    wrapped_offset = cursor
    wrapped_dek = data[cursor : cursor + wrapped_length]
    cursor += wrapped_length
    payload_ciphertext = data[cursor:]
    if (
        len(payload_nonce) != AES_NONCE_BYTES
        or len(wrapped_dek) != wrapped_length
        or not payload_ciphertext
    ):
        raise ValueError("truncated synthetic envelope")
    return (
        Envelope(
            suite=suite,
            aad=aad,
            payload_nonce=payload_nonce,
            payload_ciphertext=payload_ciphertext,
            wrapped_dek=wrapped_dek,
        ),
        wrapped_offset,
    )


def _write_atomic(path: Path, data: bytes) -> int:
    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix="envelope-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = handle.name
            written = handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
        return written
    finally:
        if temporary_path is not None:
            Path(temporary_path).unlink(missing_ok=True)


def _in_place_rewrap(
    path: Path,
    adapter: Any,
    source_keypair: Any,
    target_keypair: Any,
) -> int:
    envelope, wrapped_offset = _deserialize(path.read_bytes())
    migrated = rewrap(envelope, adapter, source_keypair, target_keypair)
    if len(migrated.wrapped_dek) != len(envelope.wrapped_dek):
        raise ValueError("rewrap changed wrapped-DEK length")
    with path.open("r+b") as handle:
        handle.seek(wrapped_offset)
        written = handle.write(migrated.wrapped_dek)
        handle.flush()
        os.fsync(handle.fileno())
    return written


def _measure(operation: Callable[[], int]) -> tuple[list[float], int]:
    for _ in range(WARMUP):
        operation()
    values: list[float] = []
    last_written = 0
    for _ in range(N):
        started = time.perf_counter_ns()
        last_written = operation()
        values.append((time.perf_counter_ns() - started) / 1000.0)
    return values, last_written


def _percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _stats(values: list[float], logical_bytes: int) -> dict[str, float]:
    mean = statistics.fmean(values)
    p50 = _percentile(values, 0.50)
    return {
        "mean_us": mean,
        "stddev_us": statistics.stdev(values),
        "p50_us": p50,
        "p95_us": _percentile(values, 0.95),
        "min_us": min(values),
        "max_us": max(values),
        "logical_throughput_mib_s_p50": logical_bytes * 1_000_000.0 / (p50 * 1024.0**2),
        "logical_throughput_mib_s_mean": logical_bytes
        * 1_000_000.0
        / (mean * 1024.0**2),
    }


def _suite_names() -> tuple[str, ...]:
    if "native" in available_mlkem_backends():
        return SUITES
    return (
        "rsa-3072-oaep",
        "ml-kem-768-python",
        "hybrid-x25519-ml-kem-768",
    )


def _run_operation(
    *,
    operation: str,
    path: Path,
    payload: bytes,
    adapter: Any,
    keypairs: tuple[Any, Any],
) -> tuple[dict[str, Any], bool]:
    initial = seal(payload, adapter, keypairs[0])
    initial_bytes, _ = _serialize(initial)
    _write_atomic(path, initial_bytes)
    state = [0]

    if operation == "seal_atomic_write":

        def callback() -> int:
            envelope = seal(payload, adapter, keypairs[0])
            data, _ = _serialize(envelope)
            return _write_atomic(path, data)

        logical_bytes = len(initial_bytes)
        payload_rewritten = True
    elif operation == "rewrap_in_place":

        def callback() -> int:
            source = keypairs[state[0]]
            target = keypairs[1 - state[0]]
            written = _in_place_rewrap(path, adapter, source, target)
            state[0] = 1 - state[0]
            return written

        logical_bytes = len(initial.wrapped_dek)
        payload_rewritten = False
    elif operation == "rotate_atomic_replace":

        def callback() -> int:
            source = keypairs[state[0]]
            target = keypairs[1 - state[0]]
            current, _ = _deserialize(path.read_bytes())
            plaintext = open_envelope(current, adapter, source)
            rotated = rotate(current, plaintext, adapter, target)
            del plaintext
            data, _ = _serialize(rotated)
            written = _write_atomic(path, data)
            state[0] = 1 - state[0]
            return written

        logical_bytes = len(initial_bytes)
        payload_rewritten = True
    else:
        raise ValueError(f"unknown storage operation: {operation}")

    values, file_write_bytes = _measure(callback)
    final, _ = _deserialize(path.read_bytes())
    verified = open_envelope(final, adapter, keypairs[state[0]]) == payload
    return (
        {
            "operation": operation,
            "n": N,
            "warmup": WARMUP,
            "payload_rewritten": payload_rewritten,
            "logical_rewrite_bytes": logical_bytes,
            "file_write_bytes": file_write_bytes,
            "envelope_bytes": len(initial_bytes),
            "fsync": True,
            "storage_scope": "local tempfile filesystem",
            "verification_passed": verified,
            **_stats(values, logical_bytes),
        },
        verified,
    )


def run_benchmark(
    out: Path = ARTIFACTS,
    artifact_prefix: str = "m1_storage_e2e",
) -> dict[str, Any]:
    """Measure actual envelope crypto and local-file write paths."""

    if not artifact_prefix or Path(artifact_prefix).name != artifact_prefix:
        raise ValueError("artifact_prefix must be a non-empty file stem")
    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("end-to-end storage benchmark requires a clean Git worktree")
    out = out.resolve()
    started_at = _utc_now()
    run_id = (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        f"-M1-storage-e2e-n{N}-warmup{WARMUP}"
    )
    rows: list[dict[str, Any]] = []
    suite_names = _suite_names()
    operations = (
        "seal_atomic_write",
        "rewrap_in_place",
        "rotate_atomic_replace",
    )
    for suite in suite_names:
        adapter = adapter_for_suite(
            suite, native_mlkem="native" in available_mlkem_backends()
        )
        keypairs = (adapter.generate_keypair(), adapter.generate_keypair())
        for payload_size in PAYLOAD_SIZES:
            payload = os.urandom(payload_size)
            for operation in operations:
                with tempfile.TemporaryDirectory(prefix="insurance-e2e-") as directory:
                    result, verified = _run_operation(
                        operation=operation,
                        path=Path(directory) / "envelope.bin",
                        payload=payload,
                        adapter=adapter,
                        keypairs=keypairs,
                    )
                if not verified:
                    raise AssertionError(
                        f"post-benchmark verification failed for {suite}/{payload_size}/{operation}"
                    )
                rows.append(
                    {
                        "measurement_type": "local_storage_e2e",
                        "suite": adapter.name,
                        "backend": getattr(adapter, "backend", "native"),
                        "payload_plaintext_bytes": payload_size,
                        **result,
                    }
                )
            del payload

    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / f"{artifact_prefix}.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    finished_at = _utc_now()
    summary = {
        "run_id": run_id,
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "local_synthetic_envelope_end_to_end_storage",
        "started_at": started_at,
        "finished_at": finished_at,
        "python": platform.python_version(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "params": {
            "n": N,
            "warmup": WARMUP,
            "payload_plaintext_bytes": list(PAYLOAD_SIZES),
            "suites": list(suite_names),
            "operations": list(operations),
            "aad": AAD.decode("ascii"),
            "storage_scope": "local tempfile filesystem",
            "fsync": True,
            "fixture": "synthetic random plaintext; not retained",
        },
        "artifacts": {
            "benchmark": str(csv_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    }
    json_path = out / f"{artifact_prefix}.json"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_path = out / "run_manifest.json"
    existing = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(existing, list):
        raise ValueError("run_manifest.json must contain an array")
    existing.append(
        {
            "run_id": run_id,
            "git_commit": commit,
            "dirty": dirty,
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
            "kyber_py": importlib.metadata.version("kyber-py"),
            "backend": "native" if "native" in available_mlkem_backends() else "python",
            "host": summary["host"],
            "params": summary["params"],
            "started_at": started_at,
            "finished_at": finished_at,
            "artifacts": summary["artifacts"]
            | {
                "summary_json": str(json_path.relative_to(REPO_ROOT)).replace("\\", "/")
            },
        }
    )
    manifest_path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark actual synthetic envelope storage operations"
    )
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument(
        "--prefix",
        default="m1_storage_e2e",
        help="artifact file stem; use a host-specific stem to avoid overwriting",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            run_benchmark(args.out, artifact_prefix=args.prefix),
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
