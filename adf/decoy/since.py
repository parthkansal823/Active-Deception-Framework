"""
What people did since the twin was made (own view, adf/proxy/ownview.py), so that a restart of the proxy forgets nobody.

The twin holds an invented counterpart for everything typed in, and only the proxy knows which is whose. That
was in memory: after a restart, whoever had joined or changed their password could not sign in any more. Each change
the application accepted is now written down, and at the start all of them are done again in the same order.

The file lies beside the copy of the real database that the twin was made from, and holds the same kind of data.
Protect both alike. Two things are not in it as they are:
  * a password, unless the application itself keeps it so. The application's own digest is stored, and for a salted
    password a new one of the same slow kind, not the quick one the proxy uses in memory;
  * a session token, neither the application's (its SHA-256) nor the twin's (hidden under the application's).

Making the twin anew deletes the file: the new twin already contains these people. The copies of the application must
keep their data too: one that starts again from load.sql knows none of them, and then the twin has to be made anew.
"""

from __future__ import annotations

import hashlib
import json
import random
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from adf import nested
from adf.decoy import stored_password

FILE = "since.sqlite"
_KEEP_TOKENS = 30 * 86400


def _under(token: str, copy: str, text: bytes) -> bytes:
    """`text` hidden under a token that nobody can guess, and the same again to read it."""
    pad = hashlib.shake_256(nested.whole(f"{copy}\0{token}").encode()).digest(len(text))
    return bytes(a ^ b for a, b in zip(text, pad, strict=True))


def _digest(token: str) -> str:
    return hashlib.sha256(nested.whole(token).encode()).hexdigest()


class Since:
    def __init__(self, folder: Path, twin) -> None:
        path = folder / FILE
        path.touch(mode=0o600)
        self._twin, self._lock = twin, threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")       # as in adf/proxy/remember.py
        self._db.execute("CREATE TABLE IF NOT EXISTS changes (n INTEGER PRIMARY KEY, what TEXT)")
        self._db.execute("CREATE TABLE IF NOT EXISTS signed_in (token TEXT, copy TEXT, who TEXT, theirs BLOB, at REAL, PRIMARY KEY (token, copy))")
        self._db.execute("DELETE FROM signed_in WHERE at < ?", (time.time() - _KEEP_TOKENS,))
        self._db.execute("CREATE TABLE IF NOT EXISTS born (copy TEXT, id TEXT, theirs TEXT, PRIMARY KEY (copy, id))")
        #: Everybody a change can be about: people of the copied database, who joined, and visitors without an account.
        self._people = {own.ref: own for own in twin.people()}
        before = self._db.execute("SELECT n, what FROM changes ORDER BY n").fetchall()
        for n, what in before:
            self._again(n, json.loads(what))
        twin.round = str(len(before) or "")

    # -- writing --

    def note(self, typed_by, account, new, *, by_twin: bool, drawn: dict[str, str], keys: tuple[str, ...] = (), files: dict | None = None) -> None:
        """A change the application accepted. `typed_by`: whose values they are; `account`: whose name or password
        is changed, None for nobody's or for somebody joining. `keys`: those of `drawn` the account can be entered with.
        `files`: uploaded, digest of the invented one -> of the real one. May be slow: call it in a thread."""
        slow = {h: self._slowly(password) for h, password in new.fresh.items()}
        new.fresh.clear()
        what = {"by": self._ref(typed_by), "for": account.ref if account is not None else "",
                "pairs": [(k[1], self._twin.typed[k]) for k in new.values if isinstance(k, tuple)] + [(real, fake) for fake, real in drawn.items()],
                "names": new.names, "passwords": {slow.get(h, h): fake for h, fake in new.passwords.items()},
                "slow": next(iter(slow.values()), ""), "usernames": sorted(new.names.keys() & self._twin.usernames), "by_twin": by_twin}
        what |= ({"keys": list(keys)} if keys else {}) | ({"files": files} if files else {})
        what |= {"mixes": list(new.mixes)} if new.mixes else {}
        if not (what["pairs"] or what["names"] or what["passwords"] or files or new.mixes):
            return
        with self._lock:        # in ASCII: half a letter can be written down so, and is read again as it was typed
            n = self._db.execute("INSERT INTO changes (what) VALUES (?)", (json.dumps(what),)).lastrowid
            if self._joins(what):
                new.ref = f"n{n}"
                self._people[new.ref] = new

    def note_tokens(self, own, tokens: dict[str, dict[str, str]]) -> None:
        """copy -> {the application's token: that copy's}, for somebody who has just been let in. The copy "" only
        says whose token it is."""
        with self._lock:
            self._db.executemany("INSERT OR REPLACE INTO signed_in VALUES (?,?,?,?,?)",
                                 [(_digest(real), copy, self._ref(own), _under(real, copy, nested.whole(theirs).encode()), time.time())
                                  for copy, pairs in tokens.items() for real, theirs in pairs.items()])

    def note_born(self, rows: list[tuple[str, str, str]]) -> None:
        """(copy, the application's identifier of a new row, that copy's), for adf/proxy/newborn.py."""
        with self._lock:
            self._db.executemany("INSERT OR IGNORE INTO born VALUES (?,?,?)", rows)

    def born(self) -> list[tuple[str, str, str]]:
        with self._lock:
            return self._db.execute("SELECT copy, id, theirs FROM born ORDER BY rowid").fetchall()

    def _ref(self, own) -> str:
        if not own.ref:
            own.ref = "v" + secrets.token_hex(8)
            self._people[own.ref] = own
        return own.ref

    def _slowly(self, password: str) -> str:
        like = self._twin.any_salted
        salt = self._twin.shape(random.SystemRandom(), stored_password.salt_of(like))
        return stored_password.stored_like(like, password, salt)

    # -- reading --

    @staticmethod
    def _joins(what: dict) -> bool:
        return not what["for"] and bool(what["names"]) and bool(what["passwords"])

    def _who(self, ref: str):
        if ref not in self._people:
            self._people[ref] = self._twin.somebody(ref)
        return self._people[ref]

    def _again(self, n: int, what: dict) -> None:
        by, account = self._who(what["by"]), self._who(what["for"]) if what["for"] else None
        new = self._twin.typed_before(by, what["pairs"], what["names"], what["passwords"], set(what["usernames"]))
        new.mixes = dict.fromkeys(what.get("mixes", ()), new)
        by.mixes = by.mixes or dict.fromkeys(new.mixes, by)
        self._twin.accepted(account, new, by_twin=what["by_twin"])
        if self._joins(what):
            new.ref = f"n{n}"
            self._people[new.ref] = new
        if what["slow"]:
            (account or new).salted = what["slow"]
        whose = account or (new if self._joins(what) else by)
        for key in what.get("keys", ()):
            self._twin.can_enter(whose, key)
        for invented, real in what.get("files", {}).items():
            self._twin.files[invented] = whose.key, real

    def whose(self, token: str):
        """(account, copy -> that copy's token) of somebody who signed in before the restart, or None."""
        with self._lock:
            rows = self._db.execute("SELECT copy, who, theirs FROM signed_in WHERE token = ?", (_digest(token),)).fetchall()
        if not rows or rows[0][1] not in self._people:
            return None
        return self._people[rows[0][1]], {copy: _under(token, copy, theirs).decode() for copy, _, theirs in rows if copy}


def forget(folder: Path) -> None:
    for path in folder.glob(FILE + "*"):
        path.unlink()
