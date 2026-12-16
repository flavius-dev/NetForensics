"""SQL conditions shared by the filtered lists. Values are always parameters."""

from __future__ import annotations

from collections.abc import Sequence

# Both directions. The unary plus keeps SQLite off the address indexes: one
# host can own most of the rows.
SAME_ENDPOINTS = (
    "((+src_ip = ? AND src_port IS ? AND +dst_ip = ? AND dst_port IS ?) OR "
    "(+src_ip = ? AND src_port IS ? AND +dst_ip = ? AND dst_port IS ?))"
)


def both_ways(ends: Sequence[object]) -> tuple[object, ...]:
    """Parameters of ``SAME_ENDPOINTS`` from ``(ip, port, ip, port)``."""
    return (*ends, *ends[2:], *ends[:2])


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
