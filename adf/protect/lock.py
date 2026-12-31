"""
What practice has found is closed by the site itself (semester 8)

    python -m adf.protect lock --site site                                      # attack the site on copies, and make a lock for each hole that has an owner
    python -m adf.protect serve --site site --only-locks --application ...      # one proxy before the application, and no copy of it
    python -m adf.protect serve --site site --only-locks --grow 24 ...          # and every night again

A detector stops somebody who has behaved badly, and on a site it has never seen it often sees nothing: in Homebox 0.25.0 one request changes what is somebody else's, and it looks like the
honest one beside it. Own view shows and changes nothing of others whatever is asked, and needs three copies of the site. This stands between: `practise` says which request obtains what of
whom, and that is enough to write down the question the program forgets to ask (adf/proxy/locks.py).

A lock is not believed. It is kept only if
  * practice's own request, sent once more with a thing that does not exist in the place of somebody else's, gets nothing any more on a copy. The judge says so, not we; and
  * nobody of that day who did nothing wrong would have been stopped by it.
The question whose it is comes first. What is still open then gets a lock of another kind, by what practice did: a command to the database, a field that nobody else sends, a page nobody opens.
What it cannot close is said. A lock is no repair: `holes` makes tests for whoever writes one.

*Closest:* "virtual patches" that a scanner hands to a firewall (ThreadFix, 2010 on) forbid signs and patterns, and a number that belongs to somebody else has none. BOLA defences that look owners up
are written by hand for each route, or learn from traffic what is usual. Here the hole is found, the question is derived and the result is tried, by the program, for a site it was not told about.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
import tempfile
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path

from adf.features.taught import kind_of
from adf.protect.breach import Sent
from adf.protect.practise import Found, Practice, Sparring
from adf.protect.retest import _named, _names_of, _table_of
from adf.protect.ways import places
from adf.proxy.locks import _ANY, Lock, Whose, _called, apply, fits, load, save


@dataclass
class Locked:
    locks: list[Lock] = field(default_factory=list)
    closed: list[str] = field(default_factory=list)            # forms of requests that get nothing any more
    open: dict[str, str] = field(default_factory=dict)         # form -> why it is still open
    in_the_way: dict[str, int] = field(default_factory=dict)   # locks that were not kept: honest people do this too, so many of them
    honest: int = 0                                            # requests of that day that were asked again, and none is touched by a lock that was kept

    def lines(self) -> list[str]:
        return [f"{len(self.locks)} locks, which close {len(self.closed)} of {len(self.closed) + len(self.open)} forms of request that got something. None of {self.honest} honest requests of that day meets one.",
                *(f"  {x}" for x in sorted(map(str, self.locks))), *(f"  STILL OPEN  {form}   ({why})" for form, why in sorted(self.open.items())),
                *(f"  not kept: {x}   (honest visitors did so {n} times)" for x, n in sorted(self.in_the_way.items()))]


class Locksmith(Sparring):
    """Practice, and then a lock for each hole that has an owner."""

    def _read(self):
        self.day = super()._read()
        return self.day

    def practise(self, dialect) -> Practice:
        out = super().practise(dialect)
        self.locked = self.fit(out.found)
        return out

    def make_locks(self) -> Locked:
        found = self._search(self._read())
        self.say(f"{found.tried} requests of our own on copies, {len(found.found)} got something.")
        self.locked = self.fit(found.found)
        return self.locked

    def fit(self, found: list[Found]) -> Locked:
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            whose = self._whose(conn)
            wanted = [self._candidates(conn, whose, f) for f in found]
        first = self._tried(found, wanted)
        if not first.open:
            return first
        wanted = [some if f.form in first.closed else some + self._of_another_kind(f) for f, some in zip(found, wanted, strict=True)]
        return self._tried(found, wanted)

    def _tried(self, found: list[Found], wanted: list[list[Lock]]) -> Locked:
        out = Locked()
        chosen, out.in_the_way, out.honest = self._not_in_the_way({x for some in wanted for x in some})
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            whose, tests = self._whose(conn), {}
            for n, (f, some) in enumerate(zip(found, wanted, strict=True)):
                if mine := [x for x in chosen if x in some or fits(x.route, f.steps[-1].path) and x.method == f.steps[-1].method]:
                    last, remark = self._asked_through(mine, whose, f)
                    if remark:
                        tests[str(n)] = [*f.steps[:-1], last]
        still = {n: self._still(n, t) for t in [self.tester(tests, 11)] for n in tests} if tests else {}
        by: dict[str, list[str]] = defaultdict(list)            # form -> why each request of it is still open, "" if it is not
        for n, f in enumerate(found):
            by[f.form].append(still[str(n)] if str(n) in still else self._why_not(f, wanted[n], out))
        out.closed = [form for form, why in by.items() if not any(why)]
        out.open = {form: next(filter(None, why)) for form, why in by.items() if any(why)}
        useful = {x for n, f in enumerate(found) if still.get(str(n)) == "" for x in chosen if x.method == f.steps[-1].method and fits(x.route, f.steps[-1].path)}
        out.locks = sorted((x for x in _together(chosen) if x in useful), key=str)
        return out

    def _whose(self, conn: sqlite3.Connection) -> Whose:
        return Whose(conn, self.plan, staff=self.rules.get("staff", ""), members=self.settings.get("ADF_DECOY__MEMBER_ROWS", ""))

    def _asks(self, whose: Whose, f: Found) -> str | None:
        """Who is signed in at the last request."""
        s = f.steps[-1]
        sign = next((x for x in reversed(f.steps[:-1]) if self._is_login(x)), None) if s.signed or s.cookies else None
        return whose.person(self._name(sign)) if sign is not None else None

    def _candidates(self, conn: sqlite3.Connection, whose: Whose, f: Found) -> list[Lock]:
        """Every place of this request in which somebody else's thing is named."""
        s, person, out = f.steps[-1], self._asks(whose, f), []
        guest = person is None
        values = {str(p.value): name for p, name in _named(s)}
        for p, word in _named(s):
            if isinstance(p.value, bool) or not isinstance(p.value, str | int) or p.where == "path" and p.at[0] < 2:
                continue
            tables = {t.name: t for t in self.plan.tables.values() if t.personal}
            if not re.fullmatch(r"[-+]?\d{1,15}", str(p.value)):    # a name, a title, an identifier that was drawn: it says itself what it is
                meant = list(tables.values())
            else:                                               # 7 is anything. The word before it says which, /users/v1/7 the one before that
                words = [word, *(reversed(s.path.split("/")[1:p.at[0]]) if p.where == "path" else ())]
                meant = [tables[name] for name in [next(filter(None, (_table_of(w, tables) for w in words if w)), None)] if name]
            for t in meant:
                for column in _names_of(conn, t):
                    if whose.somebody_elses(t.name, column, p.value, person):
                        out.append(Lock(s.method, self._route(s, p, values), p.where, _called(p, s.path), t.name, column, signed=not guest, guest=guest, how=f.how))
                        break
        return out

    def _of_another_kind(self, f: Found) -> list[Lock]:
        """For a hole in which no thing of somebody's is named, by what was done to get through it."""
        s, out = f.steps[-1], []
        lock = lambda where="", name="", p=None, **more: Lock(s.method, self._route(s, p, {}), where, name, "", "", guest=True, how=f.how, **more)
        if "a command" in f.how:
            for p in places(s):
                if isinstance(p.value, str) and kind_of(p.value) in ("{sql}", "{quote}"):
                    out.append(lock(p.where, _called(p, s.path), p, kind="text" if re.search(r"['\"`\\\\]", p.value) else "digits"))
            return out
        for m in re.finditer(r"with (?:the filters? )?([\w.]+)(?: and ([\w.]+))? written into it|with the filters? ([\w.]+)(?: and ([\w.]+))?", f.how):
            for name in filter(None, m.groups()):
                out += [lock(p.where, _called(p, s.path), p, kind="field") for p in places(s) if p.where != "path" and p.name == name]
        if out:
            return out
        if "a page nobody has opened" in f.how and s.method == "GET":
            return [lock(kind="page")]
        return [lock(kind="signed")] if "without signing in" in f.how else []

    def _route(self, s: Sent, p, values: dict) -> str:
        """The address, with a star where a thing is named."""
        parts = [x for x in s.path.split("/") if x]
        there = self._values()
        star = lambda n, x: p is not None and p.where == "path" and str(n + 1) == _called(p, s.path) or x.isdigit() or x in there
        return "/" + "/".join(_ANY if star(n, urllib.parse.unquote(x)) else urllib.parse.unquote(x).lower() for n, x in enumerate(parts))

    def _not_in_the_way(self, some: set[Lock]) -> tuple[list[Lock], dict[str, int], int]:
        """The honest requests of that day, with the real data and the people who made them."""
        met, honest = Counter(), 0
        with tempfile.TemporaryDirectory(prefix="adf-lock-") as d:
            self.site.snapshot(Path(d) / "now.sqlite")
            with contextlib.closing(sqlite3.connect(Path(d) / "now.sqlite")) as conn:
                whose = self._whose(conn)
                for visit, at in self.day.at.items():
                    if {*self.day.reads, *self.day.changes} & set(at) and visit not in self.not_hostile:
                        continue
                    keys = [str(k) for k in self.day.accounts.get(visit, ())]
                    for i in at:
                        s = self.sent[i]
                        honest += 1
                        if (s.signed or s.cookies) and not keys:
                            continue                            # joined that day, and is not in these data
                        for x in some:
                            if x.method == s.method and fits(x.route, s.path) and apply([x], whose, s.method, s.path, s.query, s.body.encode("utf-8", "surrogateescape"), s.kind,
                                                                                       keys[-1] if keys and (s.signed or s.cookies) else None)[0]:
                                met[x] += 1
        return [x for x in some if not met[x]], {str(x): n for x, n in met.items()}, honest

    def _asked_through(self, locks: list[Lock], whose: Whose, f: Found) -> tuple[Sent, str]:
        s = f.steps[-1]
        other, remark = apply(locks, whose, s.method, s.path, s.query, s.body.encode("utf-8", "surrogateescape"), s.kind, self._asks(whose, f))
        return (replace(s, path=other.path, query=other.query, body=other.body.decode("utf-8", "surrogateescape")), remark) if other else (s, "")

    def _still(self, n: str, t) -> str:
        return f"it still {t.harm(n)} what is others', with the lock" if t.harm(n) else ""

    def _why_not(self, f: Found, wanted: list[Lock], out: Locked) -> str:
        if any(str(x) in out.in_the_way for x in wanted):
            return "honest visitors ask for others' things in the same way"
        return "nothing in this request names a thing that somebody owns" if not wanted else "its lock did not hold"


def _together(locks: list[Lock]) -> list[Lock]:
    """The same place for those who are signed in and for those who are not is one lock."""
    out: dict[tuple, Lock] = {}
    for x in locks:
        key = x.kind, x.method, x.route, x.where, x.name, x.table, x.column
        out[key] = replace(out[key], signed=out[key].signed or x.signed, guest=out[key].guest or x.guest) if key in out else x
    return list(out.values())


def keep_locks(smith: Locksmith, folder: Path) -> Locked:
    """For the proxy, which looks for a new file every few seconds. A lock from an earlier night stays: that practice did not find the hole again does not say that it is gone.
    Only an honest visitor who meets it opens it again."""
    out, file = smith.locked, folder / "locks.json"
    before = load(file) if file.exists() else []
    known = {(x.kind, x.method, x.route, x.where, x.name, x.table, x.column) for x in out.locks}
    older = [x for x in before if (x.kind, x.method, x.route, x.where, x.name, x.table, x.column) not in known]
    kept, met, _ = smith._not_in_the_way(set(older)) if older else ([], {}, 0)
    out.in_the_way |= met
    out.locks = sorted([*out.locks, *kept], key=str)
    folder.mkdir(parents=True, exist_ok=True)
    smith.plan.save(folder / "plan.json")
    save(out.locks, file)
    return out
