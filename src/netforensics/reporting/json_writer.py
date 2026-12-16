"""Canonical JSON, written piece by piece so a long timeline is never held whole.

The output equals ``json.dumps(value, sort_keys=True, separators=(",", ":"))``,
so anyone can recompute the content hash from a parsed report.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping
from typing import Any

Write = Callable[[str], object]


def write_json(write: Write, value: Any) -> None:
    """Like ``json.dumps``, but an iterator is written as a list, item by item."""
    if isinstance(value, Mapping):
        write("{")
        for index, key in enumerate(sorted(value)):
            write(("," if index else "") + json.dumps(key) + ":")
            write_json(write, value[key])
        write("}")
    elif isinstance(value, (list, tuple, Iterator)):
        write("[")
        for index, item in enumerate(value):
            if index:
                write(",")
            write_json(write, item)
        write("]")
    else:
        write(json.dumps(value))
