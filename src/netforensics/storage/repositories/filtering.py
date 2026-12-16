"""SQL conditions shared by the filtered lists. Values are always parameters."""

from __future__ import annotations

from collections.abc import Sequence


def like_pattern(text: str) -> str:
    """A ``LIKE ... ESCAPE '\\'`` pattern matching ``text`` literally, anywhere."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def where(conditions: Sequence[tuple[object, str]]) -> tuple[str, list[object]]:
    """``(" AND ...", parameters)`` for the conditions whose value is not None.

    Each condition repeats its value once per ``?`` it contains.
    """
    sql, values = "", []
    for value, condition in conditions:
        if value is not None:
            sql += f" AND {condition}"
            values += [value] * condition.count("?")
    return sql, values
