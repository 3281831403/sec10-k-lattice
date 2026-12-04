"""k-anonymity generalization lattice over three quasi-identifiers.

Each record carries an age, a zip and a sex.  Generalizing every field to a
level yields one lattice node; the smallest node whose equivalence classes all
reach the k threshold is published, everything coarser is rejected.
"""

from __future__ import annotations

FIELDS = ("age", "zip", "sex")
MAX_LEVEL = {"age": 2, "zip": 2, "sex": 1}
STATES = ("draft", "released", "withdrawn")
EVENTS = ("release", "withdraw")
TERMINAL = ("withdrawn",)
TRANSITIONS = {
    ("draft", "release"): "released",
    ("released", "withdraw"): "withdrawn",
}
_ERROR = "invalid lattice input"


def parse_record(text):
    """Split one record into its three quasi-identifiers."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip().lower()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
    for name in FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    return {name: fields[name] for name in FIELDS}


def check_levels(levels):
    """Return the level triple in field order."""
    if not isinstance(levels, dict):
        raise ValueError(_ERROR)
    if set(levels) != set(FIELDS):
        raise ValueError(_ERROR)
    chosen = {}
    for name in FIELDS:
        value = levels[name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 0 <= value <= MAX_LEVEL[name]:
            raise ValueError(_ERROR)
        chosen[name] = value
    return tuple(chosen[name] for name in FIELDS)


def generalize(field, value, level):
    """Generalize one field value to a level, preserving its domain."""
    if field not in FIELDS:
        raise ValueError(_ERROR)
    if isinstance(level, bool) or not isinstance(level, int):
        raise ValueError(_ERROR)
    if not 0 <= level <= MAX_LEVEL[field]:
        raise ValueError(_ERROR)
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if field == "age":
        if not text.isascii() or not text.isdigit() or len(text) > 3:
            raise ValueError(_ERROR)
        number = int(text)
        if not 0 <= number <= 130:
            raise ValueError(_ERROR)
        if level == 0:
            return str(number)
        if level == 1:
            low = number // 10 * 10
            return "%d-%d" % (low, low + 9)
        return "*"
    if field == "zip":
        if len(text) != 5 or not text.isascii() or not text.isdigit():
            raise ValueError(_ERROR)
        if level == 0:
            return text
        if level == 1:
            return text[:3] + "xx"
        return "*"
    if text not in ("f", "m", "x"):
        raise ValueError(_ERROR)
    if level == 0:
        return text
    return "*"


def enumerate_nodes():
    """List every lattice node, ordered by level sum then by triple."""
    nodes = [
        (age, zip_level, sex)
        for age in range(MAX_LEVEL["age"] + 1)
        for zip_level in range(MAX_LEVEL["zip"] + 1)
        for sex in range(MAX_LEVEL["sex"] + 1)
    ]
    nodes.sort(key=lambda node: (sum(node), node))
    return nodes


def k_anonymity(rows, levels, k):
    """Group the rows at one node and report the class statistics."""
    if not isinstance(rows, list) or not rows:
        raise ValueError(_ERROR)
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValueError(_ERROR)
    if not 2 <= k <= len(rows):
        raise ValueError(_ERROR)
    node = check_levels(levels)
    classes = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(_ERROR)
        if any(name not in row for name in FIELDS):
            raise ValueError(_ERROR)
        key = tuple(generalize(name, row[name], node[index])
                    for index, name in enumerate(FIELDS))
        classes[key] = classes.get(key, 0) + 1
    suppressed = 0
    for size in classes.values():
        if size < k:
            suppressed += size
    return {
        "classes": len(classes),
        "min_size": min(classes.values()),
        "suppressed": suppressed,
    }


def choose_node(rows, k):
    """Return the first node in lattice order that reaches the threshold."""
    if not isinstance(rows, list) or not rows:
        raise ValueError(_ERROR)
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValueError(_ERROR)
    if not 2 <= k <= len(rows):
        raise ValueError(_ERROR)
    for node in enumerate_nodes():
        levels = {name: node[index] for index, name in enumerate(FIELDS)}
        if k_anonymity(rows, levels, k)["min_size"] >= k:
            return node
    raise ValueError(_ERROR)


def lattice_state(state, event):
    """Advance the publication state; withdrawn is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk parse, levels, threshold, generalize, policy, state and settle."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "node": None,
        "min_size": None,
        "state": None,
    }
    if not isinstance(ctx, dict) or not isinstance(text, str):
        return result
    chunks = [part.strip() for part in text.split("|")]
    if not chunks or any(not chunk for chunk in chunks):
        return result
    try:
        rows = [parse_record(chunk) for chunk in chunks]
    except (ValueError, TypeError):
        return result
    state = ctx.get("state")
    event = ctx.get("event")
    result["state"] = state if state in STATES else None
    result["stage"] = "levels"
    result["reason"] = "bad_levels"
    try:
        node = check_levels(ctx.get("levels"))
    except (ValueError, TypeError):
        return result
    result["stage"] = "threshold"
    result["reason"] = "bad_threshold"
    k = ctx.get("k")
    if isinstance(k, bool) or not isinstance(k, int) or not 2 <= k <= len(rows):
        return result
    result["stage"] = "generalize"
    result["reason"] = "bad_value"
    try:
        stats = k_anonymity(rows, ctx.get("levels"), k)
    except (ValueError, TypeError):
        return result
    if stats["min_size"] < k:
        result["stage"] = "policy"
        result["reason"] = "below_k"
        result["min_size"] = stats["min_size"]
        return result
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = lattice_state(state, event)
    except ValueError:
        return result
    result["node"] = node
    result["min_size"] = stats["min_size"]
    result["state"] = settled
    result["verdict"] = "publish"
    result["stage"] = "settle"
    result["reason"] = ""
    return result
