"""
JSON from a stranger, read only as deep as every part of the proxy can follow (semester 8).

Python's reader gives up at some hundred levels, and what goes through the result again gives up earlier. That is no ValueError, so the detector stumbled, and
a detector that stumbles fails open: an injection beside a field of 450 brackets was run by the application and not judged (docs/DECISIONS.md, 2026-12-30).
Half a letter is the other thing that it reads and cannot follow (docs/DECISIONS.md, 2027-01-01).
So a body nested deeper than `MOST` is refused at the door, and in any other place it counts as text that is not JSON. No form and no page needs a tenth of it.
"""

from __future__ import annotations

import json
import re

MOST = 100
#: A string, also one that is cut short. It never fails to match, so a hostile text takes no longer than another of its length.
_TEXT = re.compile(r'"[^"\\]*(?:\\(?:.|\Z)[^"\\]*)*(?:"|\Z)', re.S)
_BRACKET = re.compile(r"[\[\]{}]")


#: Half of a letter. A byte that is no UTF-8 is read as one, and JSON may name one: "\\udcc2". Python cannot write it down, or hash it, or look it up.
_HALF = re.compile("[\ud800-\udfff]")
_NAMES_HALF = re.compile(r"\\u[dD][89a-fA-F]")


def whole(text: str) -> str:
    """With the sign for "unreadable" instead of half letters, as applications store them."""
    return _HALF.sub("\ufffd", text)


def all_whole(x):
    """The same for everything in a list or a dictionary."""
    if isinstance(x, str):
        return whole(x)
    if isinstance(x, list):
        return [all_whole(v) for v in x]
    return {whole(k): all_whole(v) for k, v in x.items()} if isinstance(x, dict) else x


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
    # by name, or in bytes that json.loads lets pass: ED A0 80 is no UTF-8
    if b"\xed" in text or _NAMES_HALF.search(text.decode("latin-1")) if isinstance(text, bytes) else _NAMES_HALF.search(text):
        return all_whole(json.loads(text))
    return json.loads(text)
