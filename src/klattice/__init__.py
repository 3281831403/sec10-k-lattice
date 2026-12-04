"""k-anonymity generalization lattice."""

from .lattice import (
    FIELDS,
    MAX_LEVEL,
    STATES,
    choose_node,
    check_levels,
    enumerate_nodes,
    evaluate,
    generalize,
    k_anonymity,
    lattice_state,
    parse_record,
)

__all__ = [
    "FIELDS",
    "MAX_LEVEL",
    "STATES",
    "choose_node",
    "check_levels",
    "enumerate_nodes",
    "evaluate",
    "generalize",
    "k_anonymity",
    "lattice_state",
    "parse_record",
]