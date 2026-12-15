"""Tests for Theorem 1 (WSPT global optimality) and AWS artifact integrity."""

from __future__ import annotations

import hashlib
import itertools
import json
import random
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"


def _weighted_completion_time(order: list[tuple[float, float]]) -> float:
    elapsed = 0.0
    total = 0.0
    for weight, proc_time in order:
        elapsed += proc_time
        total += weight * elapsed
    return total


def test_wspt_matches_exhaustive_oracle_in_single_bottleneck_regime() -> None:
    rng = random.Random(20261216)
    for _ in range(25):
        items = [
            (rng.uniform(0.5, 20.0), rng.uniform(0.1, 5.0))
            for _ in range(7)
        ]
        wspt_order = sorted(items, key=lambda pair: pair[0] / pair[1], reverse=True)
        wspt_cost = _weighted_completion_time(wspt_order)
        best_cost = min(
            _weighted_completion_time(list(perm))
            for perm in itertools.permutations(items)
        )
        assert abs(wspt_cost - best_cost) <= 1e-9


def test_aws_artifacts_and_checksums_are_valid() -> None:
    sums_file = ARTIFACTS / "SHA256SUMS_aws"
    assert sums_file.exists(), "SHA256SUMS_aws missing"
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hash, filename = line.split()
        target = ARTIFACTS / filename
        assert target.exists(), f"Missing artifact: {filename}"
        actual_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual_hash == expected_hash, f"Checksum mismatch for {filename}"

    manifest = json.loads((ARTIFACTS / "aws_bench_manifest.json").read_text(encoding="utf-8"))
    assert manifest["dirty"] is False
    assert manifest["region"] == "ap-northeast-2"
    assert manifest["cleanup"]["s3_bucket_deleted"] is True
    assert manifest["cleanup"]["src_key_scheduled_deletion"] == "scheduled_7d"
    assert manifest["cleanup"]["dst_key_scheduled_deletion"] == "scheduled_7d"
