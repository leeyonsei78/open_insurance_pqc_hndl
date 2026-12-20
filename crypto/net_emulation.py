"""E2: emulated networked KMS and object store for DEK-only re-wrapping.

Pre-registered in ``paper/artifacts/extra_prereg.json`` (experiment E2).

A local HTTP service (Python standard library, real TCP sockets on 127.0.0.1)
exposes three operations on 2 KiB sidecar envelopes (the pre-registered
1 KiB does not fit the 1148-byte ML-KEM-768 wrapped DEK):

- ``GET /obj/<id>``  returns the stored sidecar (object-store GetObject);
- ``POST /reencrypt`` unwraps a legacy RSA-3072-OAEP wrapped DEK and re-wraps
  it with native ML-KEM-768 inside the service (KMS ReEncrypt); a token bucket
  limits this call to ``--kms-qps`` per second and answers HTTP 429 when empty;
- ``PUT /obj/<id>``  stores the re-wrapped sidecar (object-store PutObject).

Network delay is emulated by sleeping RTT/2 when a request arrives and RTT/2
before the response is sent. Clients retry 429 responses with exponential
backoff and full jitter. Completion times are wall-clock seconds from the first
measured request, and the exposure metric is the same retention-weighted area
as in the simulator (excluded A2 records count as zero).

This is an emulation calibrated to the AWS measurements, not a measurement of
AWS. Everything is synthetic: no real record, identifier or key is used, and
no key material is written to any artifact.

Usage:
    python -m crypto.net_emulation [--out paper/artifacts] [--quick]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import http.client
import importlib.metadata
import json
import math
import os
import platform
import queue
import random
import socket
import statistics
import subprocess
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .kem import AAD, MLKEMAdapter, RSAOAEPAdapter

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"

SIDECAR_BYTES = 2048  # deviation from the 1 KiB pre-registration: ML-KEM-768 wrapped DEK is 1148 bytes
WARMUP = 50
N_RECORDS = 1000
SEED = 42
Q_DAY = 2033
KMS_QPS = 200
BUCKET_CAPACITY = 20  # 100 ms of burst at 200 requests/s
RTTS_MS = (5, 50, 150)
WORKERS = (1, 4, 16, 64)
ARMS = ("A0", "A1", "A2", "B1")
BACKOFF_BASE_S = 0.010
BACKOFF_CAP_S = 1.0
MAX_ATTEMPTS = 50


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(REPO_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git_snapshot() -> tuple[str, bool]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO_ROOT, capture_output=True,
        text=True, check=True,
    ).stdout
    return commit, bool(status.strip())


def _pad(wrapped: bytes) -> bytes:
    if len(wrapped) + 4 > SIDECAR_BYTES:
        raise ValueError("wrapped DEK does not fit in the sidecar")
    body = len(wrapped).to_bytes(4, "big") + wrapped
    return body + b"\x00" * (SIDECAR_BYTES - len(body))


def _unpad(sidecar: bytes) -> bytes:
    length = int.from_bytes(sidecar[:4], "big")
    return sidecar[4 : 4 + length]


class TokenBucket:
    def __init__(self, rate: float, capacity: int) -> None:
        self.rate = rate
        self.capacity = capacity
        self.tokens = float(capacity)
        self.updated = time.perf_counter()
        self.lock = threading.Lock()

    def take(self) -> bool:
        with self.lock:
            now = time.perf_counter()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            return False


class EmulatedService:
    """In-process HTTP service holding sidecars and the KMS keys."""

    def __init__(self, rtt_ms: float, kms_qps: int) -> None:
        self.half_rtt = rtt_ms / 2000.0
        self.bucket = TokenBucket(kms_qps, BUCKET_CAPACITY)
        self.store: dict[str, bytes] = {}
        self.store_lock = threading.Lock()
        self.legacy = RSAOAEPAdapter(3072)
        self.target = MLKEMAdapter("native")
        self.legacy_keys = self.legacy.generate_keypair()
        self.target_keys = self.target.generate_keypair()
        self.counters = defaultdict(int)
        self.counter_lock = threading.Lock()
        service = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            # Without TCP_NODELAY, Nagle's algorithm and delayed ACK add about
            # 40 ms to every request that carries a body on loopback.
            disable_nagle_algorithm = True

            def log_message(self, *args: Any) -> None:  # silence
                return

            def _reply(self, status: int, body: bytes = b"") -> None:
                time.sleep(service.half_rtt)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0"))
                return self.rfile.read(length) if length else b""

            def do_GET(self) -> None:
                time.sleep(service.half_rtt)
                key = self.path.removeprefix("/obj/")
                with service.store_lock:
                    data = service.store.get(key)
                service._count("get")
                self._reply(200 if data is not None else 404, data or b"")

            def do_PUT(self) -> None:
                body = self._body()
                time.sleep(service.half_rtt)
                key = self.path.removeprefix("/obj/")
                with service.store_lock:
                    service.store[key] = body
                service._count("put")
                self._reply(200)

            def do_POST(self) -> None:
                body = self._body()
                time.sleep(service.half_rtt)
                if self.path != "/reencrypt":
                    self._reply(404)
                    return
                if not service.bucket.take():
                    service._count("throttled")
                    self._reply(429)
                    return
                dek = service.legacy.unwrap(service.legacy_keys.private, _unpad(body), AAD)
                wrapped = service.target.wrap(service.target_keys.public, dek, AAD)
                service._count("reencrypt")
                self._reply(200, _pad(wrapped))

        class Server(ThreadingHTTPServer):
            # The default listen backlog of 5 drops connections when 16 or 64
            # workers connect at once, which stalls them for seconds.
            request_queue_size = 256

        self.server = Server(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def _count(self, name: str) -> None:
        with self.counter_lock:
            self.counters[name] += 1

    def load(self, record_ids: list[str]) -> None:
        for record_id in record_ids:
            dek = os.urandom(32)
            wrapped = self.legacy.wrap(self.legacy_keys.public, dek, AAD)
            self.store[record_id] = _pad(wrapped)

    def verify(self, record_ids: list[str]) -> int:
        ok = 0
        for record_id in record_ids:
            wrapped = _unpad(self.store[record_id])
            self.target.unwrap(self.target_keys.private, wrapped, AAD)
            ok += 1
        return ok

    def __enter__(self) -> "EmulatedService":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


class _NoDelayConnection(http.client.HTTPConnection):
    """Client connection with TCP_NODELAY (see the server handler)."""

    def connect(self) -> None:
        super().connect()
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def _migrate(conn: http.client.HTTPConnection, record_id: str, rng: random.Random) -> dict[str, Any]:
    conn.request("GET", f"/obj/{record_id}")
    response = conn.getresponse()
    sidecar = response.read()
    if response.status != 200:
        raise RuntimeError(f"GET failed: {response.status}")
    attempts = 0
    throttled = 0
    while True:
        attempts += 1
        conn.request("POST", "/reencrypt", body=sidecar)
        response = conn.getresponse()
        new_sidecar = response.read()
        if response.status == 200:
            break
        if response.status != 429 or attempts >= MAX_ATTEMPTS:
            raise RuntimeError(f"ReEncrypt failed: {response.status}")
        throttled += 1
        time.sleep(rng.uniform(0, min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2 ** (attempts - 1))))
    conn.request("PUT", f"/obj/{record_id}", body=new_sidecar)
    response = conn.getresponse()
    response.read()
    if response.status != 200:
        raise RuntimeError(f"PUT failed: {response.status}")
    return {"attempts": attempts, "throttled": throttled}


def _run_queue(port: int, record_ids: list[str], workers: int, seed: int) -> tuple[dict[str, float], list[dict[str, Any]], float, float]:
    work: queue.Queue[str] = queue.Queue()
    for record_id in record_ids:
        work.put(record_id)
    completions: dict[str, float] = {}
    details: list[dict[str, Any]] = []
    lock = threading.Lock()
    start_event = threading.Event()
    ready = threading.Barrier(workers + 1)
    t0_holder: list[float] = []
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        rng = random.Random(seed * 1000 + index)
        conn = _NoDelayConnection("127.0.0.1", port, timeout=60)
        try:
            conn.connect()  # keep-alive connection set up before the clock starts
            ready.wait()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
            ready.abort()
            return
        start_event.wait()
        try:
            while True:
                try:
                    record_id = work.get_nowait()
                except queue.Empty:
                    return
                began = time.perf_counter()
                info = _migrate(conn, record_id, rng)
                finished = time.perf_counter()
                with lock:
                    completions[record_id] = finished - t0_holder[0]
                    details.append({"latency_ms": (finished - began) * 1000.0, **info})
        except BaseException as exc:  # noqa: BLE001 - surfaced after join
            errors.append(exc)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
    for thread in threads:
        thread.start()
    try:
        ready.wait()
    except threading.BrokenBarrierError:
        pass
    t0_holder.append(time.perf_counter())
    start_event.set()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - t0_holder[0]
    if errors:
        raise errors[0]
    return completions, details, t0_holder[0], elapsed


def _quantile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    pos = (len(ordered) - 1) * p
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def run_cell(records: list[Any], arm: str, rtt_ms: float, workers: int, kms_qps: int) -> dict[str, Any]:
    from simulator.policy import select_records

    selection = select_records(records, arm, Q_DAY)
    ordered_ids = [record.record_id for record in selection.ordered]
    warm_ids = [f"WARM-{i:03d}" for i in range(WARMUP)]
    with EmulatedService(rtt_ms, kms_qps) as service:
        service.load(warm_ids + ordered_ids)
        _run_queue(service.port, warm_ids, workers, SEED + 7)
        time.sleep(BUCKET_CAPACITY / kms_qps)  # refill the bucket after warm-up
        base = dict(service.counters)
        completions, details, _t0, elapsed = _run_queue(service.port, ordered_ids, workers, SEED)
        counters = {k: service.counters[k] - base.get(k, 0) for k in service.counters}
        verified = service.verify(ordered_ids)
    weighted_total = sum(record.remaining_years for record in records)
    exposure = sum(
        record.remaining_years * completions.get(record.record_id, 0.0) / 86400.0
        for record in records
    )
    latencies = [d["latency_ms"] for d in details]
    return {
        "arm": arm,
        "rtt_ms": rtt_ms,
        "workers": workers,
        "kms_qps_limit": kms_qps,
        "n_records": len(records),
        "migrated": len(ordered_ids),
        "verified_unwraps": verified,
        "E_w_days": exposure / weighted_total,
        "E_w_seconds": exposure / weighted_total * 86400.0,
        "makespan_s": elapsed,
        "reencrypt_goodput_per_s": len(ordered_ids) / elapsed if elapsed else 0.0,
        "latency_p50_ms": _quantile(latencies, 0.50),
        "latency_p95_ms": _quantile(latencies, 0.95),
        "latency_mean_ms": statistics.fmean(latencies) if latencies else 0.0,
        "throttled_429": counters.get("throttled", 0),
        "reencrypt_ok": counters.get("reencrypt", 0),
        "migrations_with_retry": sum(1 for d in details if d["throttled"] > 0),
    }


def run(out: Path, quick: bool = False, allow_dirty: bool = False) -> dict[str, Any]:
    from simulator.ledger import generate_ledger

    commit, dirty = _git_snapshot()
    if dirty and not allow_dirty:
        raise RuntimeError("E2 requires a clean Git worktree")
    started_at = _utc_now()
    n = 100 if quick else N_RECORDS
    rtts = (5,) if quick else RTTS_MS
    worker_levels = (1, 4) if quick else WORKERS
    records = generate_ledger(n, SEED)
    rows = []
    for rtt in rtts:
        for workers in worker_levels:
            for arm in ARMS:
                row = run_cell(records, arm, rtt, workers, KMS_QPS)
                rows.append(row)
                print(json.dumps({k: row[k] for k in ("arm", "rtt_ms", "workers", "E_w_seconds", "reencrypt_goodput_per_s", "throttled_429")}), flush=True)
    # A2 reduction and B1 check per cell
    by_cell: dict[tuple[float, int], dict[str, float]] = defaultdict(dict)
    for row in rows:
        by_cell[(row["rtt_ms"], row["workers"])][row["arm"]] = row["E_w_days"]
    cell_rows = []
    for (rtt, workers), values in sorted(by_cell.items()):
        cell_rows.append(
            {
                "rtt_ms": rtt,
                "workers": workers,
                "A2_reduction_vs_A0": 1.0 - values["A2"] / values["A0"],
                "A1_reduction_vs_A0": 1.0 - values["A1"] / values["A0"],
                "B1_over_A0": values["B1"] / values["A0"],
            }
        )
    name = "extra_e2_netemu_quick" if quick else "extra_e2_netemu"
    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / f"{name}_runs.csv"
    cells_path = out / f"{name}_cells.csv"
    for path, data in ((runs_path, rows), (cells_path, cell_rows)):
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(data[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(data)
    summary = {
        "run_id": f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{name}",
        "git_commit": commit,
        "dirty": dirty,
        "measurement_type": "extra_e2_emulated_network",
        "preregistration": "paper/artifacts/extra_prereg.json",
        "started_at": started_at,
        "finished_at": _utc_now(),
        "host": {
            "os": platform.platform(),
            "cpu": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
            "cryptography": importlib.metadata.version("cryptography"),
        },
        "params": {
            "n_records": n,
            "seed": SEED,
            "warmup_per_cell": WARMUP,
            "rtt_ms": list(rtts),
            "workers": list(worker_levels),
            "arms": list(ARMS),
            "kms_qps_limit": KMS_QPS,
            "bucket_capacity": BUCKET_CAPACITY,
            "backoff": {"base_s": BACKOFF_BASE_S, "cap_s": BACKOFF_CAP_S, "jitter": "full"},
            "legacy_wrap": "rsa-3072-oaep",
            "target_wrap": "ml-kem-768-native",
            "sidecar_bytes": SIDECAR_BYTES,
            "deviation_from_prereg": "sidecar enlarged from 1 KiB to 2 KiB because the ML-KEM-768 wrapped DEK is 1148 bytes",
            "status": "emulation calibrated to AWS measurements; not an AWS measurement",
        },
        "artifacts": {
            "runs": _rel(runs_path),
            "cells": _rel(cells_path),
            "runs_sha256": hashlib.sha256(runs_path.read_bytes()).hexdigest(),
            "cells_sha256": hashlib.sha256(cells_path.read_bytes()).hexdigest(),
        },
    }
    (out / f"{name}_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    if not quick:
        manifest_path = out / "run_manifest.json"
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        existing.append(summary)
        manifest_path.write_text(
            json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="E2 emulated networked KMS/object-store run")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    parser.add_argument("--quick", action="store_true", help="smoke run: N=100, RTT 5 ms, workers 1 and 4")
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()
    summary = run(args.out.resolve(), args.quick, args.allow_dirty)
    print(json.dumps({"run_id": summary["run_id"], "artifacts": summary["artifacts"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
