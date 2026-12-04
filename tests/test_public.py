"""Public smoke tests for the k-anonymity lattice."""

from __future__ import annotations

import pytest

from klattice import (
    check_levels,
    choose_node,
    enumerate_nodes,
    evaluate,
    generalize,
    k_anonymity,
    lattice_state,
    parse_record,
)

ROWS = [
    "age=34; zip=94107; sex=f",
    "age=36; zip=94108; sex=m",
    "age=52; zip=10001; sex=f",
    "age=54; zip=10002; sex=m",
]
DATASET = "|".join(ROWS)
FULL = {"age": 1, "zip": 1, "sex": 1}


def rows():
    return [parse_record(text) for text in ROWS]


def held(stage, reason, state=None, min_size=None):
    return {
        "verdict": "none",
        "stage": stage,
        "reason": reason,
        "node": None,
        "min_size": min_size,
        "state": state,
    }


def test_record_is_strict() -> None:
    assert parse_record("Age=34; Zip=94107; Sex=F") == {
        "age": "34",
        "zip": "94107",
        "sex": "f",
    }
    with pytest.raises(ValueError):
        parse_record(ROWS[0] + "; age=35")
    with pytest.raises(ValueError):
        parse_record(ROWS[0] + "; note=1")
    with pytest.raises(ValueError):
        parse_record("age=34; zip=94107")
    with pytest.raises(ValueError):
        parse_record("age=34; zip=; sex=f")


def test_levels_are_exact() -> None:
    assert check_levels({"sex": 1, "age": 0, "zip": 2}) == (0, 2, 1)
    with pytest.raises(ValueError):
        check_levels({"age": 0, "zip": 0})
    with pytest.raises(ValueError):
        check_levels({"age": 0, "zip": 0, "sex": 0, "note": 0})
    with pytest.raises(ValueError):
        check_levels({"age": True, "zip": 0, "sex": 0})
    with pytest.raises(ValueError):
        check_levels({"age": 3, "zip": 0, "sex": 0})
    with pytest.raises(ValueError):
        check_levels({"age": "1", "zip": 0, "sex": 0})


def test_generalization_domains() -> None:
    assert generalize("age", "34", 0) == "34"
    assert generalize("age", "34", 1) == "30-39"
    assert generalize("age", "99", 1) == "90-99"
    assert generalize("age", "34", 2) == "*"
    assert generalize("zip", "94107", 0) == "94107"
    assert generalize("zip", "94107", 1) == "941xx"
    assert generalize("zip", "94107", 2) == "*"
    assert generalize("sex", "F", 0) == "f"
    assert generalize("sex", "F", 1) == "*"
    for bad in ("abc", "9410", "941077"):
        with pytest.raises(ValueError):
            generalize("zip", bad, 1)
    with pytest.raises(ValueError):
        generalize("sex", "q", 0)
    with pytest.raises(ValueError):
        generalize("age", "34", 3)


def test_lattice_order_and_threshold() -> None:
    nodes = enumerate_nodes()
    assert len(nodes) == 18
    assert nodes[0] == (0, 0, 0)
    assert nodes[1:4] == [(0, 0, 1), (0, 1, 0), (1, 0, 0)]
    assert nodes[-1] == (2, 2, 1)
    assert choose_node(rows(), 2) == (1, 1, 1)
    assert choose_node(rows(), 3) == (2, 2, 1)
    assert k_anonymity(rows(), FULL, 2) == {
        "classes": 2,
        "min_size": 2,
        "suppressed": 0,
    }
    assert k_anonymity(rows(), {"age": 1, "zip": 1, "sex": 0}, 2) == {
        "classes": 4,
        "min_size": 1,
        "suppressed": 4,
    }


def test_state_machine_and_pipeline() -> None:
    assert lattice_state("draft", "release") == "released"
    assert lattice_state("released", "withdraw") == "withdrawn"
    for event in ("release", "withdraw"):
        with pytest.raises(ValueError):
            lattice_state("withdrawn", event)
    with pytest.raises(ValueError):
        lattice_state("draft", "withdraw")
    assert evaluate(DATASET, {"k": 2, "levels": FULL, "state": "draft", "event": "release"}) == {
        "verdict": "publish",
        "stage": "settle",
        "reason": "",
        "node": (1, 1, 1),
        "min_size": 2,
        "state": "released",
    }
    assert evaluate(DATASET, {
        "k": 2,
        "levels": {"age": 1, "zip": 1, "sex": 0},
        "state": "draft",
        "event": "release",
    }) == held("policy", "below_k", state="draft", min_size=1)
    assert evaluate(DATASET, {"k": 2, "levels": FULL, "state": "released", "event": "release"}) == held(
        "state", "bad_transition", state="released")
    assert evaluate(DATASET, {"k": 2, "levels": FULL, "state": "withdrawn", "event": "release"}) == held(
        "state", "bad_transition", state="withdrawn")