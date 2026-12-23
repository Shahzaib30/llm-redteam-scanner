"""A small JSONPath subset: $.a.b[0].c and ['odd key']. Enough to address one value."""

from __future__ import annotations

import re
from typing import Any

_TOKEN = re.compile(r"\.?([A-Za-z_][\w-]*)|\[(\d+)\]|\['([^']+)'\]")


class PathError(ValueError):
    pass


def parse_path(path: str) -> list[str | int]:
    rest = path[1:] if path.startswith("$") else path
    tokens: list[str | int] = []
    pos = 0
    while pos < len(rest):
        match = _TOKEN.match(rest, pos)
        if not match:
            raise PathError(f"invalid JSON path {path!r}")
        key, index, quoted = match.groups()
        tokens.append(int(index) if index is not None else key or quoted)
        pos = match.end()
    return tokens


def get_path(data: Any, path: str) -> Any:
    current = data
    for token in parse_path(path):
        try:
            if isinstance(token, int) != isinstance(current, list):
                raise TypeError
            current = current[token]
        except (KeyError, IndexError, TypeError):
            raise PathError(f"{path!r} not found in the response (stopped at {token!r})") from None
    return current


def set_path(data: Any, path: str, value: Any) -> None:
    """Set a value in place, creating missing objects. List positions must already exist."""
    tokens = parse_path(path)
    if not tokens:
        raise PathError("cannot replace the document root")
    current = data
    try:
        for token in tokens[:-1]:
            if isinstance(token, str) and isinstance(current, dict):
                current = current.setdefault(token, {})
            else:
                current = current[token]
        current[tokens[-1]] = value
    except (KeyError, IndexError, TypeError):
        raise PathError(f"{path!r} does not fit the request body") from None
