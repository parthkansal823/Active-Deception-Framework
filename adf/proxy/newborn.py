"""
New rows whose identifier every copy draws for itself (own view, adf/proxy/ownview.py).

Rows that were there when the twin was made have the same identifier everywhere. A new row that is counted (1, 2, 3) mostly has it too. But many
applications draw 0d778e99-771f-49e8-8a6c-41c65d5fccee instead, and then the visitor was shown the twin's, which the application has never seen:
in Homebox nobody could put a new thing into a new place (found 2026-12-31). Here is written down which identifier of a copy is which of the
application's. The visitor is shown the application's own, so that a link they keep, print or send stays right, and each copy is asked with its own.

An identifier is no secret here: the twin has always kept those that were there. A token, a key or a code is one, and is never exchanged by this.

Two answers belong together place by place. In a list, a new row is found by its other fields, or because only one is new on both sides. Where that is
not certain nothing is written down: a wrong pair would show and change somebody else's row, a missing one is answered "not found".

A code is another matter: an invitation, with which a guest joins. The visitor may be told the application's own only if it was drawn now, and for them. The copy on which
changes are tried first (adf/proxy/trial.py) knows both: it holds the real data, so a secret that was there before is the same in its answer and in the application's, and only
one that has just been drawn is another; and it sees whose rows were touched. Without that copy the code of the twin is shown, and the application refuses the guest.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from adf.decoy import twin as twins

FORM = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|[0-9a-f]{32}|[0-9a-f]{24}|[0-7][0-9A-HJKMNP-TV-Z]{25}|c[a-z0-9]{24}"     # UUID, the same without hyphens, MongoDB, ULID, cuid
_IN_TEXT = re.compile(rf"(?<![0-9A-Za-z])(?:{FORM})(?![0-9A-Za-z])")
_ALONE = re.compile(FORM)
_CODE = re.compile(r"[\w-]{8,}")
_SECRET = re.compile(r"token|secret|passw|hash|sign|code|otp|session|csrf|(?:api|private|access)_?key|^key$|url$", re.I)
_TAME = re.compile(r"/[\w/.-]*"), re.compile(r"[\w=&.,-]*")
_TWICE = 2


class Newborn:
    def __init__(self, database: Path, plan, keep, before: list[tuple[str, str, str]] = ()) -> None:
        """`database`: the twin as it was made. `keep(rows)` writes (copy, the application's, the copy's) down. `before`: what has been written down."""
        self._db, self._where = sqlite3.connect(f"file:{database}?mode=ro", uri=True, check_same_thread=False), []
        for t in plan.tables.values():
            if t.key:
                with contextlib.suppress(sqlite3.Error):
                    first = self._db.execute(f"SELECT {twins._q(t.key)} FROM {twins._q(t.name)} WHERE {twins._q(t.key)} IS NOT NULL LIMIT 1").fetchone()
                    if first and isinstance(first[0], str) and _ALONE.fullmatch(first[0]):
                        self._where.append((t.name, t.key))
        #: Applications that count their rows need none of this, and are not touched by it.
        self.needed = bool(self._where)
        self._keep = keep
        self._theirs: dict[str, dict[str, str]] = {}            # copy -> the application's identifier -> the copy's
        self._true: dict[str, dict[str, str]] = {}              # copy -> the copy's -> the application's
        self._codes: dict[str, dict[str, str]] = {}             # copy -> a code the application has drawn for a visitor -> the one this copy has drawn. One way: nobody is told what a copy's stands for
        self._asked: Counter = Counter()                        # identifiers nobody could explain: how often it was tried
        for copy, true, theirs in before:
            if copy.endswith("?"):
                self._codes.setdefault(copy[:-1], {})[true] = theirs
            else:
                self._add(copy, true, theirs)

    def _add(self, copy: str, true: str, theirs: str) -> bool:
        a, b = self._theirs.setdefault(copy, {}), self._true.setdefault(copy, {})
        if true in a or theirs in b:
            return False
        a[true], b[theirs] = theirs, true
        return True

    # -- both ways --

    def for_copy(self, copy: str, text: str) -> str:
        if text and (known := self._theirs.get(copy)):
            text = _IN_TEXT.sub(lambda m: known.get(m[0], m[0]), text)
        if text and (codes := self._codes.get(copy)):
            text = _CODE.sub(lambda m: codes.get(m[0], m[0]), text)
        return text

    def body_for_copy(self, copy: str, body: bytes) -> bytes:
        """Letter by letter, whatever the rest of it is: an uploaded picture stays the same."""
        return self.for_copy(copy, body.decode("latin-1")).encode("latin-1") if body and (self._theirs.get(copy) or self._codes.get(copy)) else body

    def for_visitor(self, copy: str, text: str) -> str:
        known = self._true.get(copy)
        return _IN_TEXT.sub(lambda m: known.get(m[0], m[0]), text) if known and text else text

    def is_code(self, name: str, one: object, other: object) -> bool:
        """Have two copies drawn a code for the same thing, each its own? A time is none, and an identifier is dealt with above."""
        return (isinstance(one, str) and isinstance(other, str) and one != other and len(one) == len(other) and _CODE.fullmatch(one) is not None and _CODE.fullmatch(other) is not None
                and not twins._MOMENT.search(name) and not re.match(r"\d{4}-\d\d", one) and not (_ALONE.fullmatch(one) and not _SECRET.search(name)))

    def explains(self, v: object) -> bool:
        """Has every copy its own for this already? Then nothing has to be invented for it."""
        return isinstance(v, str) and any(v in known for known in (*self._codes.values(), *self._theirs.values()))

    def note_code(self, copy: str, true: str, theirs: str) -> None:
        """Whoever is told of it may be anybody: a guest types the code on an invitation."""
        self._codes.setdefault(copy, {})[true] = theirs
        self._keep([(copy + "?", true, theirs)])

    # -- which is which --

    def _old(self, x: str) -> bool:
        """Was it there when the twin was made?"""
        return any(self._db.execute(f"SELECT 1 FROM {twins._q(t)} WHERE {twins._q(k)} = ?", (x,)).fetchone() for t, k in self._where)

    def strange(self, text: str) -> set[str]:
        """Identifiers in this answer, already in the visitor's terms, that are neither old nor explained."""
        known = {true for pairs in self._theirs.values() for true in pairs}
        return {x for x in set(_IN_TEXT.findall(text)) - known if self._asked[x] < _TWICE and not self._old(x)}

    def in_vain(self, strange: set[str]) -> None:
        self._asked.update(strange)
        if len(self._asked) > 10_000:
            self._asked.clear()

    @staticmethod
    def may_ask(path: str, query: str) -> bool:
        """The application is asked by the proxy only for what cannot be an attack: words, numbers and nothing else."""
        return bool(_TAME[0].fullmatch(path)) and ".." not in path and bool(_TAME[1].fullmatch(query))

    def note(self, copy: str, theirs, true) -> int:
        """What the copy has answered, in the visitor's terms, and what the application has. Returns how many new pairs were found."""
        found = [(copy, b, a) for a, b in self._pairs(theirs, true) if self._add(copy, b, a)]
        if found:
            self._keep(found)
        return len(found)

    def note_address(self, copy: str, theirs: str, true: str) -> int:
        """`Location: /things/<identifier>`"""
        a, b = _IN_TEXT.findall(theirs), _IN_TEXT.findall(true)
        return self.note(copy, a, b) if len(a) == len(b) == 1 else 0

    def _new(self, x, name: str = "") -> bool:
        return isinstance(x, str) and _ALONE.fullmatch(x) is not None and not _SECRET.search(name) and not any(x in known for pairs in (self._theirs, self._true) for known in pairs.values()) and not self._old(x)

    def _pairs(self, a, b, name: str = "") -> Iterator[tuple[str, str]]:
        if isinstance(a, dict) and isinstance(b, dict):
            for k in a.keys() & b.keys():
                yield from self._pairs(a[k], b[k], str(k))
        elif isinstance(a, list) and isinstance(b, list):
            yield from self._in_lists(a, b, name)
        elif a != b and self._new(a, name) and self._new(b, name):
            yield a, b

    def _in_lists(self, a: list, b: list, name: str) -> Iterator[tuple[str, str]]:
        of = [{}, {}]                                   # what says which row it is -> the rows
        for side, rows in zip(of, (a, b), strict=True):
            for x in rows:
                side.setdefault(self._says(x, name), []).append(x)
        left = [[], []]
        for says in of[0].keys() | of[1].keys():
            x, y = (side.get(says, []) for side in of)
            if len(x) == len(y) == 1:
                yield from self._pairs(x[0], y[0], name)
            else:
                left[0] += x
                left[1] += y
        new = [[x for x in rows if self._is_new(x, name)] for rows in left]
        if len(new[0]) == len(new[1]) == 1:
            yield from self._pairs(new[0][0], new[1][0], name)

    def _identifier(self, x, name: str):
        """The row's own identifier, or the thing itself in a list of identifiers."""
        if isinstance(x, dict):
            return next((x[k] for k in ("id", "_id", "uuid", "uid") if isinstance(x.get(k), str)), None)
        return x if isinstance(x, str) and _ALONE.fullmatch(x) else None

    def _is_new(self, x, name: str) -> bool:
        return self._new(self._identifier(x, name), name)

    def _says(self, x, name: str):
        mine = self._identifier(x, name)
        if mine is not None and not self._new(mine, name):
            return "it is", mine
        if isinstance(x, dict):                         # new, or without an identifier: by everything that is neither a time nor drawn
            return "it has", tuple(sorted((k, repr(v)) for k, v in x.items() if not isinstance(v, (dict, list)) and not twins._MOMENT.search(k)
                                          and not (isinstance(v, str) and (_ALONE.fullmatch(v) or re.match(r"\d{4}-\d\d-\d\d", v)))))
        return "it is", None if mine is not None else repr(x)
