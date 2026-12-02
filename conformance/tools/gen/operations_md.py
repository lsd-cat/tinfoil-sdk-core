"""A parser for the operations table of docs/conformance.md: the
markdown table whose first two columns are the operation and its inputs. An
input is a backticked name; `same as X` inherits X's inputs (X must come
first). The result keeps the table's order."""
from __future__ import annotations

import re


class ParseError(ValueError):
    pass


def cells(row: str) -> list[str]:
    """The cells of one `| a | b |` row; an escaped `\\|` stays in its cell."""
    return [c.strip() for c in re.split(r"(?<!\\)\|", row)[1:-1]]


def parse(text: str) -> dict[str, list[str]]:
    """operation -> input names."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("|")
                  and [c.lower() for c in cells(line)[:2]] == ["operation", "inputs"]), None)
    if start is None:
        raise ParseError("no table with `operation` and `inputs` as its first columns")
    rows = []
    for line in lines[start:]:  # that table only; the document has others
        if not line.startswith("|"):
            break
        rows.append(cells(line))
    out: dict[str, list[str]] = {}
    for row in rows[1:]:
        if len(row) < 2 or set(row[0]) <= set("-: "):
            continue  # the separator row
        m = re.match(r"`(\w+)`", row[0])
        if not m:
            raise ParseError(f"operation cell without a backticked name: {row[0]!r}")
        names = re.findall(r"`([\w.]+)`", row[1])
        inputs = [n for n in names if n not in out]
        for n in names:
            if n in out:
                inputs += out[n]  # `same as X`
        out[m.group(1)] = inputs
    return out
