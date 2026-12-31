"""
Headers with letters that are no ASCII (semester 8).

HTTP/1 does not say what they mean. Starlette reads a header as latin-1, which is right for handing it on, since every byte is a letter and comes out as it went in. httpx writes one as
ASCII and gives up, and reads one as UTF-8 if it can, which Starlette cannot write. So whoever brought a cookie with an é in it got "Internal Server Error" from the proxy and never
saw the site (docs/DECISIONS.md, 2027-01-01).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

import httpx

from adf import nested


def _bytes(text: str | bytes) -> bytes:
    if isinstance(text, bytes):
        return text
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:                  # something that we have put in ourselves
        return nested.whole(text).encode("utf-8")


def sent_on(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> list[tuple[bytes, bytes]]:
    """As httpx takes them without a word."""
    return [(_bytes(k), _bytes(v)) for k, v in (headers.items() if isinstance(headers, Mapping) else headers)]


def as_it_came(answer: httpx.Response) -> httpx.Response:
    answer.headers.encoding = "latin-1"
    return answer


def answer_with(status: int, headers, content: bytes, request: httpx.Request | None = None) -> httpx.Response:
    return as_it_came(httpx.Response(status, headers=sent_on(headers), content=content, request=request))
