"""Offline checks for the E4 AWS script (no AWS call, no boto3 needed)."""

import time

from crypto import aws_scale_e4 as e4


def test_sidecar_roundtrip_is_1_kib():
    wrapped = bytes(range(184))
    blob = e4.serialize_sidecar(wrapped)
    assert len(blob) == e4.SIDECAR_BYTES == 1024
    assert e4.parse_sidecar(blob) == wrapped


def test_plan_and_estimate_stay_under_default_cap():
    plan = e4.build_plan()
    assert len(plan["cells"]) == 9
    assert len(plan["orders"]["A0"]) == e4.N_RECORDS
    assert len(plan["orders"]["A2"]) < e4.N_RECORDS
    est = e4.estimate(plan)
    assert est["counts"]["s3_get_class_requests"] >= plan["migrations"]
    assert 0 < est["cost"]["total_usd"] < e4.DEFAULT_MAX_USD


def test_run_queue_pauses_at_deadline_and_resumes_on_same_clock(monkeypatch):
    def fake_migrate(kms, s3, bucket, dst_key, record_id, prefix):
        time.sleep(0.02)
        return {
            "get_ms": 1.0,
            "kms_reencrypt_ms": 1.0,
            "put_ms": 1.0,
            "migration_ms": 3.0,
            "sdk_retries": 0,
        }

    monkeypatch.setattr(e4, "_migrate_one", fake_migrate)
    ids = [f"R{i:02d}" for i in range(10)]
    rows: list[dict] = []
    start_epoch = time.time()
    elapsed, remaining = e4._run_queue(
        None, None, "b", "k", ids, 1, "p", rows, start_epoch, deadline=time.time() + 0.055
    )
    assert 0 < len(rows) < len(ids)
    assert remaining == ids[len(rows):]
    assert elapsed >= 0.04
    assert all(row["completion_s"] >= 0 for row in rows)

    # A second invocation resumes the rest without duplicating rows; completion
    # times remain on the original cell clock (including the pause).
    elapsed2, remaining2 = e4._run_queue(
        None, None, "b", "k", remaining, 1, "p", rows, start_epoch, deadline=None
    )
    assert remaining2 == []
    assert [row["record_id"] for row in rows] == ids
    assert elapsed2 > elapsed
    assert all(a["completion_s"] <= b["completion_s"] for a, b in zip(rows, rows[1:]))
