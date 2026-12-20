from simulator.counterfactual import CF_ARMS, Q_DAY, _selection
from simulator.ledger import generate_ledger


def test_counterfactual_selections_use_registered_eligible_set():
    records = generate_ledger(500, 42)
    a2 = _selection(records, "A2")
    fifo = _selection(records, "FIFO-over-eligible")
    wspt = _selection(records, "WSPT-over-eligible")
    assert fifo.eligible_ids == a2.eligible_ids == wspt.eligible_ids
    assert fifo.excluded_ids == a2.excluded_ids == wspt.excluded_ids
    assert not fifo.rotation and not wspt.rotation
    # FIFO over the eligible set keeps the ledger order.
    assert list(fifo.ordered) == [r for r in records if r.expiry_year > Q_DAY]
    # WSPT orders the eligible set by descending remaining retention.
    remaining = [r.remaining_years for r in wspt.ordered]
    assert remaining == sorted(remaining, reverse=True)


def test_class_only_ordering_removes_only_the_expiry_key():
    records = generate_ledger(500, 42)
    sel = _selection(records, "A1-class-only")
    assert len(sel.ordered) == len(records)
    assert sel.excluded_ids == frozenset()
    rank = {"P30": 0, "P10": 1, "P5": 2}
    keys = [(rank[r.retention_class], r.record_id) for r in sel.ordered]
    assert keys == sorted(keys)
    assert CF_ARMS == ("A0", "A1", "A1-class-only", "A2", "FIFO-over-eligible", "WSPT-over-eligible")
