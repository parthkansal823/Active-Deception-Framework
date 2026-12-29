"""
What people have shared, read from the application's own database (semester 8, `decoy.shared_rows`).

A site where people decide who sees what keeps that decision in a column: a note is PUBLIC, for members, or private. The page that shows public
notes is no safe source for them: the same page may show the private ones too, given one word more in its address. The column is.

    decoy.live_database   the file the application itself writes. It is opened for reading only
    decoy.shared_rows     memo[visibility=PUBLIC], memo[visibility=PROTECTED]:members, user.nickname, user.email@/team

`table[column=value]` is every private value in those rows, `table.column` one column of all rows, `:members` for people who are signed in.
These values are shown on the open pages only (`decoy.public_pages`), as any other public value is, or with `@/page` on that page alone.

The REAL database, and not the twin's: whoever can make the twin run a statement of theirs could mark a row there as public. A visitor who
can do so in the real one has published it without us.
"""

from __future__ import annotations

import re
import sqlite3
import threading
import time
from pathlib import Path

from adf.decoy.twin import Own, _q

_RULE = re.compile(r"(\w+)(?:\[(\w+)=([^\]]*)\])?(?:\.(\w+))?(:members)?(?:@(/\S*))?")


class Shared:
    def __init__(self, database: str, rules: str, twin, *, seconds: float = 0.5) -> None:
        self._twin, self._lock, self._seconds = twin, threading.Lock(), seconds
        #: (a page or none, for members only?) -> what is shared there
        self._found: dict[tuple[str | None, bool], Own] = {}
        self._version, self._due = None, 0.0
        self._rules = []
        for text in filter(None, (r.strip() for r in rules.split(","))):
            m = _RULE.fullmatch(text)
            if not m or not (m[2] or m[4]):
                raise ValueError(f"decoy.shared_rows: {text!r} is neither table[column=value] nor table.column")
            self._rules.append(m.groups())
        if self._rules and not Path(database).is_file():
            raise ValueError(f"decoy.shared_rows needs decoy.live_database, and {database!r} is no file")
        self._db = sqlite3.connect(f"{Path(database).resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False, timeout=2) if self._rules else None
        for table, *_ in self._rules:
            if table not in twin.replaced:
                raise ValueError(f"decoy.shared_rows: there is nothing private in a table {table!r}")

    def due(self) -> bool:
        """Has the application written anything since? A look costs some microseconds."""
        if self._db is None or time.monotonic() < self._due:
            return False
        self._due = time.monotonic() + self._seconds
        try:
            with self._lock:
                return self._db.execute("PRAGMA data_version").fetchone()[0] != self._version
        except sqlite3.Error:
            return True

    def soon(self) -> None:
        """Somebody has just changed something here: whoever comes next sees it."""
        self._due = 0.0

    def read(self) -> None:
        """May take a while: call it in a thread."""
        found: dict[tuple[str | None, bool], Own] = {}
        with self._lock:
            try:
                version = self._db.execute("PRAGMA data_version").fetchone()[0]
                for table, flag, value, column, who, page in self._rules:
                    out = found.setdefault((page, bool(who)), Own(0))
                    columns = [column] if column else self._twin.replaced[table]
                    where = f" WHERE {_q(flag)} = ?" if flag else ""
                    for row in self._db.execute(f"SELECT {', '.join(map(_q, columns))} FROM {_q(table)}{where}", (value,) if flag else ()):
                        for v in row:
                            out.values |= self._twin.keys_of(v)
            except sqlite3.Error:           # being rebuilt: what was known stays, and it is tried again
                return
            self._version, self._found = version, found

    def on(self, path: str, signed_in: bool, everywhere: bool = True) -> list[Own]:
        """What is shared on this page. `everywhere`: is it one of the open pages?"""
        return [own for (page, members), own in self._found.items() if (signed_in or not members) and
                (everywhere if page is None else re.fullmatch("[^/]+".join(map(re.escape, page.split("{id}"))), path) is not None)]

