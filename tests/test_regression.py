"""Regression tests pinning the specification's edge cases."""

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


def test_parse_rejects_structural_defects() -> None:
    assert parse_record(" Age = 34 ; ZIP = 94107 ; Sex = F ") == {
        "age": "34", "zip": "94107", "sex": "f"}
    for bad in (
        "age=34; zip=94107; sex=f; age=35",
        "age=34; zip=94107; sex=f; note=1",
        "age=34; zip=94107; sex=f; sex=g",
        "age=34; zip=94107",
        "age=34; zip=; sex=f",
        "age=34; zip=94107; sex=",
        "",
    ):
        with pytest.raises(ValueError):
            parse_record(bad)


def test_levels_require_exact_triple() -> None:
    assert check_levels({"age": 2, "zip": 2, "sex": 1}) == (2, 2, 1)
    for bad in (
        {"age": 0, "zip": 0},
        {"age": 0, "zip": 0, "sex": 0, "note": 0},
        {"age": False, "zip": 0, "sex": 0},
        {"age": 0, "zip": 3, "sex": 0},
        {"age": -1, "zip": 0, "sex": 0},
        {"age": "1", "zip": 0, "sex": 0},
        "not a dict",
    ):
        with pytest.raises(ValueError):
            check_levels(bad)


def test_generalization_forms() -> None:
    assert generalize("age", "5", 1) == "0-9"
    assert generalize("age", "130", 2) == "*"
    assert generalize("zip", "00000", 1) == "000xx"
    assert generalize("sex", "X", 0) == "x"
    assert generalize("sex", "M", 1) == "*"
    for bad in (("zip", "9410", 0), ("zip", "941077", 0), ("age", "-1", 0),
                ("age", "131", 0), ("sex", "q", 0)):
        with pytest.raises(ValueError):
            generalize(*bad)


def test_node_order_is_sum_then_lexicographic() -> None:
    nodes = enumerate_nodes()
    assert nodes == sorted(nodes, key=lambda node: (sum(node), node))
    assert nodes[4:9] == [(0, 1, 1), (0, 2, 0), (1, 0, 1), (1, 1, 0), (2, 0, 0)]
    assert choose_node(rows(), 4) == (2, 2, 1)


def test_suppression_boundary_is_strict() -> None:
    exact = [{"age": "30", "zip": "11111", "sex": "f"}] * 2 + [
        {"age": "31", "zip": "22222", "sex": "m"}] * 2
    assert k_anonymity(exact, {"age": 0, "zip": 0, "sex": 0}, 2) == {
        "classes": 2, "min_size": 2, "suppressed": 0}
    assert k_anonymity(exact, {"age": 0, "zip": 0, "sex": 0}, 3) == {
        "classes": 2, "min_size": 2, "suppressed": 4}


def test_state_and_pipeline_failures_write_nothing() -> None:
    for event in ("release", "withdraw"):
        with pytest.raises(ValueError):
            lattice_state("withdrawn", event)
    with pytest.raises(ValueError):
        lattice_state("draft", "withdraw")
    with pytest.raises(ValueError):
        lattice_state("bogus", "release")

    below = evaluate(DATASET, {"k": 2, "levels": {"age": 1, "zip": 1, "sex": 0},
                               "state": "bogus", "event": "release"})
    assert below["stage"] == "policy" and below["node"] is None
    bad_state = evaluate(DATASET, {"k": 2, "levels": FULL,
                                   "state": "released", "event": "release"})
    assert bad_state["stage"] == "state" and bad_state["node"] is None
    assert bad_state["state"] == "released"
    bad_value = evaluate(DATASET.replace("sex=m", "sex=q", 1),
                         {"k": 2, "levels": FULL,
                          "state": "draft", "event": "release"})
    assert bad_value["stage"] == "generalize" and bad_value["node"] is None
    assert evaluate(DATASET, {"k": 1, "levels": FULL,
                              "state": "draft", "event": "release"})["stage"] == "threshold"


def test_repeated_evaluation_is_stable() -> None:
    ctx = {"k": 2, "levels": FULL, "state": "draft", "event": "release"}
    assert evaluate(DATASET, ctx) == evaluate(DATASET, dict(ctx))
