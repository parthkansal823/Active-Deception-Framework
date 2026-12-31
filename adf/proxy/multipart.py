"""
Reading a multipart form (semester 8): what a browser sends when a form has a file in it.

Until 2026-12-29 the proxy took such a body for one piece of text. The meter then read the line
between two parts, which starts with `--`, as an SQL comment, and diverted every visitor who
uploaded a picture. And the twin was sent the fields as they were, real values included.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

_TEXT = re.compile(r"json|html|form-urlencoded|text/(?:plain|csv|xml)|application/(?:\S+\+)?xml")


@dataclass(frozen=True)
class Part:
    name: str
    filename: str | None        # None: an ordinary field
    start: int                  # where its content is in the body
    end: int
    kind: str = ""              # its own content type


def parts(body: bytes, content_type: str) -> list[Part]:
    """The parts of a form, in order. Empty for a body of any other kind."""
    m = re.search(r'boundary="?([^";]+)', content_type, re.I)
    if "multipart/form-data" not in content_type.lower() or not m:
        return []
    edge = b"--" + m[1].strip().encode("utf-8", "replace")
    out, at = [], body.find(edge)
    while at >= 0:
        at += len(edge)
        if body[at:at + 2] == b"--":
            break
        end = body.find(b"\r\n" + edge, at)
        stop = end if end >= 0 else len(body)               # cut short: what is there still counts
        head = body.find(b"\r\n\r\n", at, stop)
        if head >= 0:
            lines = body[at:head].decode("utf-8", "replace").split("\r\n")
            says = next((x for x in lines if x.lower().startswith("content-disposition:")), "")
            own = next((x.partition(":")[2].strip() for x in lines if x.lower().startswith("content-type:")), "")
            name = re.search(r'(?<![\w*])name="((?:\\.|[^"\\])*)"', says)
            file = re.search(r'(?<!\w)filename="((?:\\.|[^"\\])*)"', says)
            out.append(Part(name[1] if name else "", file[1] if file else None, head + 4, stop, own))
        at = end + 2 if end >= 0 else -1
    return out


def as_form(body: bytes, content_type: str) -> str:
    """The ordinary fields alone, written like a form without a file."""
    return urllib.parse.urlencode([(p.name, body[p.start:p.end].decode("utf-8", "replace"))
                                   for p in parts(body, content_type) if p.filename is None])


def is_text(message) -> bool:
    """JSON, a form, a web page, a list or plain text: something whose values the twin overlay may translate.
    Scripts, styles and pictures are the same file on both copies."""
    return _TEXT.search(message.headers.get("content-type", "").lower()) is not None


def typed_text(request, body: bytes) -> str:
    """What the visitor filled in, as text: JSON, XML or a form. "" for anything else, such as a picture."""
    kind = request.headers.get("content-type", "")
    if "multipart/form-data" in kind.lower():
        return as_form(body, kind)
    if not kind:                                # an application need not insist on it
        try:
            return body.decode("utf-8")
        except ValueError:
            return ""
    return body.decode("utf-8", "surrogateescape") if body and is_text(request) else ""


def files(body: bytes, content_type: str) -> list[tuple[str, bytes]]:
    """(name, content) of every file in a form."""
    return [(p.filename, body[p.start:p.end]) for p in parts(body, content_type) if p.filename]


def rewritten(body: bytes, content_type: str, change, file=None) -> bytes:
    """The same form with every ordinary field put through `change(name, value)`, and every file through `file(name, content)`,
    which returns both."""
    for p in reversed(parts(body, content_type)):
        if p.filename is None:
            value = body[p.start:p.end].decode("utf-8", "replace")      # as in as_form, or a stray byte hides a value
            body = body[:p.start] + change(p.name, value).encode("utf-8", "replace") + body[p.end:]
        elif file is not None:
            name, content = file(p.filename, body[p.start:p.end])
            at = body.rfind(b"\r\n\r\n", 0, p.start)
            head = max(body.rfind(b"\r\n--", 0, at), 0)
            lines = re.sub(rb"""(?<!\w)filename\*?=("(?:\\.|[^"\\])*"|[^;\r\n]*)""", lambda m: b'filename="' + name.encode("utf-8", "replace") + b'"', body[head:at])
            body = body[:head] + lines + body[at:p.start] + content + body[p.end:]
    return body
