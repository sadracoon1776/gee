"""Incremental JSONL ingestion for receive-only scanner observations.

The iterator validates and normalizes one record at a time. It performs no
network access, scanner control, or RF acquisition.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from .analyzer import Observation


def iter_jsonl(lines: Iterable[str]) -> Iterator[Observation]:
    """Yield validated observations from a JSONL text stream.

    Blank lines and comment lines are ignored. Errors include the one-based
    input line number so callers can report malformed scanner records precisely.
    """
    for line_number, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("each JSONL line must be an object")
            yield Observation.from_dict(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"line {line_number}: {exc}") from exc
