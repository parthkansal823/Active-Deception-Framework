"""
JSON from a stranger, read only as deep as every part of the proxy can follow (semester 8).

Python's reader gives up at some hundred levels, and what goes through the result again gives up earlier. That is no ValueError, so the detector stumbled, and
a detector that stumbles fails open: an injection beside a field of 450 brackets was run by the application and not judged (docs/DECISIONS.md, 2026-12-30).
So a body nested deeper than `MOST` is refused at the door, and in any other place it counts as text that is not JSON. No form and no page needs a tenth of it.
"""

from __future__ import annotations

import json
import re

MOST = 100
#: A string, also one that is cut short. It never fails to match, so a hostile text takes no longer than another of its length.
_TEXT = re.compile(r'"[^"\\]*(?:\\(?:.|\Z)[^"\\]*)*(?:"|\Z)', re.S)
_BRACKET = re.compile(r"[\[\]{}]")


def too_deep(text: str | bytes) -> bool:
    signs = (b"[", b"{") if isinstance(text, bytes) else ("[", "{")
    if sum(map(text.count, signs)) <= MOST:
        return False
    if isinstance(text, bytes):
        text = text.decode(json.detect_encoding(text), "replace")
    if text.lstrip("\ufeff \t\r\n")[:1] not in ("[", "{"):
        return False
    depth = 0
    for m in _BRACKET.finditer(_TEXT.sub("", text)):
        depth += 1 if m[0] in "[{" else -1
        if depth > MOST:
            return True
    return False


def loads(text: str | bytes):
    """json.loads, where too deep is one more ValueError."""
    if too_deep(text):
        raise ValueError("nested too deeply")
    return json.loads(text)
