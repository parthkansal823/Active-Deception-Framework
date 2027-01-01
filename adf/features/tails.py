"""
The same odd end behind one field after the other (semester 8, `application.same_tail`).

Somebody who looks for a hole takes an address that works, puts something behind the value of one field, asks, and goes on to the next field: `do=list'A=0&code=X1`, then `do=list&code=X1'A=0`.
That is no SQL, and it is not meant to be: the database is to complain. So no grammar sees it, and where the application answers with 200 all the same, nothing was refused either. A scanner did that
to the student information system of a university in 2018, and the second detector with all its repairs did not see it.

What gives it away is not the end, but that it stands behind different values of different fields, each time alone. O'Brien is the same name wherever it is typed, and a form with three widths in
inches has them in one request.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Iterator

from adf.decoy.xml_body import fields, is_xml
from adf.schema import Record

#: Between the values of a JSON body, which the dialect hands over as one text.
BETWEEN = "\x1f"
_ODD = re.compile(r"['\"`\u2019\\<]")
_LETTERS, _DIGITS = re.compile(r"[^\W\d_]+"), re.compile(r"\d+")
#: 'Brien, 's, 'accord
_A_NAME = re.compile(r"['\u2019`]a")
#: So many fields with the same end are a search for a hole. Two may be one thing that stands in two places.
FIELDS = 3
#: So many ends are remembered for one visitor, and so many fields of one request are looked at.
_ENDS, _LOOKED_AT = 60, 400


def end_of(value: str) -> tuple[str, str]:
    """(what stands before the first odd letter, the shape of the rest): `X1'A=0` is `X1` and `'a=9`. The shape is empty if there is nothing odd, or only a name such as O'Brien."""
    m = _ODD.search(value)
    if m is None:
        return value, ""
    shape = _LETTERS.sub("a", _DIGITS.sub("9", value[m.start():][:200]))[:40].strip()
    return value[:m.start()][:40], "" if _A_NAME.fullmatch(shape) else shape


def given(record: Record) -> Iterator[tuple[str, str]]:
    """Every field of a request with its name. The parts of the path have their place for a name."""
    ask = record.request
    for name, values in ask.query_params.items():
        for v in values:
            yield name, v
    for i, part in enumerate(urllib.parse.unquote(ask.path).split("/")):
        yield f"/{i}", part
    if not ask.body:
        return
    kind = ask.content_type.lower()
    if BETWEEN in ask.body or "json" in kind or "multipart/" in kind:           # the dialect has taken it apart: every value has its place for a name
        yield from ((f"#{i}", v) for i, v in enumerate(ask.body.split(BETWEEN)))
    elif is_xml(ask.body):
        yield from fields(ask.body)
    elif "=" in ask.body:
        yield from urllib.parse.parse_qsl(ask.body)


class Ends:
    """What one visitor has put behind which fields so far. Small, because the proxy copies it for every answer it thinks through."""

    def __init__(self) -> None:
        self._seen: dict[str, tuple[frozenset[str], frozenset[str]]] = {}

    def add(self, record: Record) -> bool:
        """Is this request the third field, or a later one, with the same end?"""
        here: dict[str, list[tuple[str, str]]] = {}
        for _, (name, value) in zip(range(_LOOKED_AT), given(record), strict=False):
            before, shape = end_of(value)
            if shape:
                here.setdefault(shape, []).append((name, before))
        found = False
        for shape, where in here.items():
            if len(where) > 1 or shape not in self._seen and len(self._seen) >= _ENDS:
                continue
            names, values = self._seen.get(shape, (frozenset(), frozenset()))
            (name, before), = where
            if len(names) < 2 * FIELDS:
                names, values = names | {name}, values | {before}
                self._seen[shape] = names, values
            found = found or len(names) >= FIELDS and len(values) > 1
        return found
