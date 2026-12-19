"""Offline checks for the E4 AWS script (no AWS call, no boto3 needed)."""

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
