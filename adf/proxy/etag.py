"""
Keeping the ETag true to a page the proxy has changed.

Many applications send a hash of the page with it. The proxy changes pages: it plants a bait, or
puts other values into an answer of the twin. The hash then belonged to a page nobody was sent,
and anybody who computed it could see that something sits in between: 20,367 bytes according to
the ETag, 20,394 on the wire (found on Juice Shop, 2026-12-29).

Only a tag whose rule is known is written anew: Express and every application built on it. Any
other tag is left alone, because a guess would be as wrong as the old one.
"""

from __future__ import annotations

import base64
import hashlib


def of(body: bytes) -> str:
    """What Express sends: the length in hex and 27 characters of the SHA-1."""
    return f'"{len(body):x}-{base64.b64encode(hashlib.sha1(body).digest()).decode()[:27]}"'


def renewed(tag: str, before: bytes, after: bytes) -> str:
    """The tag for `after`, if `tag` really was the hash of `before`."""
    weak, plain = tag.startswith("W/"), tag.removeprefix("W/")
    if before == after or plain != of(before):
        return tag
    return ("W/" if weak else "") + of(after)


def matches(if_none_match: str, tag: str) -> bool:
    """Does the visitor already hold this very page? (RFC 9110, weak comparison)"""
    asked = {t.strip().removeprefix("W/") for t in if_none_match.split(",") if t.strip()}
    return bool(tag) and ("*" in asked or tag.removeprefix("W/") in asked)
