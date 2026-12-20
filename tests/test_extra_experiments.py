from simulator.extra_experiments import baseline_selection
from simulator.ledger import generate_ledger


def test_e3_baselines_cover_all_records_and_sort_by_size():
    records = generate_ledger(200, 42)
    ids = {r.record_id for r in records}
    for arm in ("R", "L", "S", "R-rot", "L-rot", "S-rot", "C1-rot", "W-rot"):
        sel = baseline_selection(records, arm, 42)
        assert {r.record_id for r in sel.ordered} == ids
        assert sel.excluded_ids == frozenset()
        assert sel.rotation == arm.endswith("-rot")
    small = [r.payload_bytes for r in baseline_selection(records, "S", 42).ordered]
    large = [r.payload_bytes for r in baseline_selection(records, "L", 42).ordered]
    assert small == sorted(small)
    assert large == sorted(large, reverse=True)


def test_e3_random_order_is_seeded():
    records = generate_ledger(200, 42)
    a = [r.record_id for r in baseline_selection(records, "R", 42).ordered]
    b = [r.record_id for r in baseline_selection(records, "R", 42).ordered]
    c = [r.record_id for r in baseline_selection(records, "R", 43).ordered]
    assert a == b and a != c
