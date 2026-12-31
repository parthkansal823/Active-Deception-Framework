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

*Closest:* BACGUARD (Ndebugre, arXiv 2611.10157, November 2026) also asks the database whose a thing is, in a proxy, at every address that a description or the traffic calls sensitive, with the
key of the sessions given by hand. So that question is not ours. Here the place comes from an attack on a copy, each lock is tried before it is used, and the site itself says who somebody is. "Virtual patches"
that a scanner hands to a firewall (ThreadFix, 2010 on) forbid signs and patterns, and a number that belongs to somebody else has none.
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

from adf.decoy.twin import _q
from adf.features.taught import kind_of
from adf.protect.breach import _WORDS, Sent
from adf.protect.practise import Found, Practice, Sparring
from adf.protect.retest import _named, _names_of, _table_of
from adf.protect.ways import places, put
from adf.proxy.locks import _ANY, Lock, Whose, _called, apply, fits, load, me_in, save


_DRAWN = re.compile(r"(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|(?=.*\d)[\w-]{20,}")


@dataclass
class Locked:
    locks: list[Lock] = field(default_factory=list)
    closed: list[str] = field(default_factory=list)            # forms of requests that get nothing any more
    open: dict[str, str] = field(default_factory=dict)         # form -> why it is still open
    in_the_way: dict[str, int] = field(default_factory=dict)   # locks that were not kept: honest people do this too, so many of them
    me: dict[str, str] = field(default_factory=dict)           # where the site says who somebody is
    honest: int = 0                                            # requests of that day that were asked again, and none is touched by a lock that was kept

    def lines(self) -> list[str]:
        return [f"{len(self.locks)} locks, which close {len(self.closed)} of {len(self.closed) + len(self.open)} forms of request that got something. None of {self.honest} honest requests of that day meets one.",
                f"  Whose a session is, is asked at {self.me['path']}." if self.me else "  This site has no page that says who somebody is. Whoever signed in before the proxy was there, or in another way than the usual one, passes the locks.",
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
        self.locked.me = self.who_am_i()
        return out

    def make_locks(self) -> Locked:
        found = self._search(self._read())
        self.say(f"{found.tried} requests of our own on copies, {len(found.found)} got something.")
        self.locked = self.fit(found.found)
        self.locked.me = self.who_am_i()
        return self.locked

    def fit(self, found: list[Found]) -> Locked:
        found = found + self._without_signing_in(found)
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            whose = self._whose(conn)
            wanted = [self._candidates(conn, whose, f) for f in found]
        first = self._tried(found, wanted)
        if not first.open:
            return self._fewer(found, wanted, first)
        more = [some if f.form in first.closed else some + self._of_another_kind(f) for f, some in zip(found, wanted, strict=True)]
        out = self._tried(found, more)
        return self._fewer(found, more, out)

    def _without_signing_in(self, found: list[Found]) -> list[Found]:
        """What somebody who has signed in may not have is not for those who have not either. Practice asks that of some holes only."""
        some = {(s.method, s.path, s.query, s.body): f for f in reversed(found) if (s := f.steps[-1]).signed or s.cookies}
        asked = {(s.method, s.path, s.query, s.body) for f in found if not ((s := f.steps[-1]).signed or s.cookies)}
        guests = [replace(f, how=f"{f.how}, without signing in", steps=[replace(f.steps[-1], signed=False, claims="", cookies={})]) for f in {f.form: f for k, f in some.items() if k not in asked}.values()]
        if not guests:
            return []
        t = self.tester({str(n): f.steps for n, f in enumerate(guests)}, 9)
        return [replace(f, does=does) for n, f in enumerate(guests) if (does := t.harm(str(n)))]

    def _fewer(self, found: list[Found], wanted: list[list[Lock]], out: Locked) -> Locked:
        """Whatever is not needed goes. Where it is asked whose a thing is, a field may arrive. And a thing is asked after by its number, if that is enough: two people may write the same words."""
        at = lambda x: (x.method, x.route, x.where, x.name)
        asked = {at(x) for x in out.locks if x.kind == "owner"}
        spare = lambda x: at(x) in asked if x.kind == "field" else x.kind == "owner" and x.column != self.plan.tables[x.table].key
        if not any(map(spare, out.locks)):
            return out
        less = [[x for x in some if not spare(x)] for some in wanted]
        fewer = self._tried(found, less)
        if lost := set(out.closed) - set(fewer.closed):
            fewer = self._tried(found, [some if f.form in lost else few for f, some, few in zip(found, wanted, less, strict=True)])
        return fewer if set(fewer.closed) >= set(out.closed) else out

    def _tried(self, found: list[Found], wanted: list[list[Lock]]) -> Locked:
        out = Locked()
        chosen, out.in_the_way, out.honest = self._not_in_the_way({x for some in wanted for x in some})
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            whose, tests, nobodys = self._whose(conn), {}, set()
            for n, (f, some) in enumerate(zip(found, wanted, strict=True)):
                if mine := [x for x in chosen if x in some or fits(x.route, f.steps[-1].path) and x.method == f.steps[-1].method]:
                    last, remark, new = self._asked_through(mine, whose, f)
                    nobodys |= new
                    if remark:
                        tests[str(n)] = [*f.steps[:-1], last]
        still = {n: self._still(n, t) for t in [self.tester(tests, 11, nobodys)] for n in tests} if tests else {}
        by: dict[str, list[str]] = defaultdict(list)            # form -> why each request of it is still open, "" if it is not
        for n, f in enumerate(found):
            by[f.form].append(still[str(n)] if str(n) in still else self._why_not(f, wanted[n], out))
        out.closed = [form for form, why in by.items() if not any(why)]
        out.open = {form: next(filter(None, why)) for form, why in by.items() if any(why)}
        useful = {x for n, f in enumerate(found) if still.get(str(n)) == "" for x in chosen if x.method == f.steps[-1].method and fits(x.route, f.steps[-1].path)}
        out.locks = sorted(_together([x for x in chosen if x in useful]), key=str)
        with contextlib.closing(sqlite3.connect(self.people)) as conn:      # what is said to be closed has to be closed by these, and not by what was tried on the way
            whose = self._whose(conn)
            for f in found:
                s = f.steps[-1]
                if f.form in out.closed and not self._asked_through([x for x in out.locks if x.method == s.method and fits(x.route, s.path)], whose, f)[1]:
                    out.closed.remove(f.form)
                    out.open[f.form] = "its lock was lost"
        return out

    def who_am_i(self) -> dict[str, str]:
        """The page on which this site tells everybody who they are: path, where on it, and the column that is shown there. The proxy asks it about a session that it has not seen begin.
        Found by opening what honest visitors open, as three invented people. {} if there is none."""
        who = self.plan.tables[self.plan.identity]
        columns = [who.key, *(c for c, k in who.kinds.items() if k in ("username", "email") and c != who.key)]
        sign, seen = None, Counter()
        for i, s in enumerate(self.sent):
            if i in self.day.logins and self.day.logins[i] is not None and s.came_in:
                sign = sign or replace(self.invented.honest(s, self.taught), session="")
            elif s.method == "GET" and s.signed | bool(s.cookies) and s.status == 200 and not s.query and _ANY not in self._route(s, None, {}):
                seen[s.path] += 1
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            whose, signs, says = self._whose(conn), {}, {}
            field = next((p for p in places(sign) if str(p.value) == self._name(sign)), None) if sign else None
            as_ = next((c for c in columns if field and whose._one([c], who.name, c, field.value)), None)
            for (name,) in conn.execute(f"SELECT {_q(as_)} FROM {_q(who.name)} WHERE {_q(as_)} NOT IN ('') LIMIT 60").fetchall() if as_ else ():
                if len(says) < 3 and (person := whose.person(str(name))) is not None:
                    signs[name], says[name] = put(sign, field, name), dict(zip(columns, whose._one(columns, who.name, who.key, person), strict=True))
        likely = [p for p in map(str, self.learnt.pages) if re.search(r"(?i)(^|[/_-])(me|self|whoami|profile|account|user|session|current)($|[/_-])", p) and "{" not in p and "?" not in p]
        pages = list(dict.fromkeys([*(p for p, _ in seen.most_common(20)), *likely[:20]]))
        if len(says) < 2 or not pages:
            return {}
        t = self.tester({name: [signs[name], *(Sent("", "GET", p, signed=True, status=200) for p in pages)] for name in says}, 17)
        for n, path in enumerate(pages, 1):
            told = [(t.first[t.at[name][n]], says[name]) for name in says]
            if any(status != 200 for (status, _), _ in told):
                continue
            for column in columns:
                for at in sorted(set.intersection(*(set(there) for (_, there), _ in told)), key=len):
                    if at.startswith(".") and "[" not in at and all(is_[column] and there[at] == _WORDS.split(str(is_[column])) for (_, there), is_ in told):
                        return {"path": path, "at": at, "column": column}
        return {}

    def _whose(self, conn: sqlite3.Connection) -> Whose:
        return Whose(conn, self.plan, staff=self.rules.get("staff", ""), members=self.settings.get("ADF_DECOY__MEMBER_ROWS", ""))

    def _asks(self, whose: Whose, f: Found) -> str | None:
        """Who is signed in at the last request. "" is somebody who joined on the way: the data do not know them, and nothing in them is theirs."""
        s = f.steps[-1]
        sign = next((x for x in reversed(f.steps[:-1]) if self._is_login(x)), None) if s.signed or s.cookies else None
        return whose.person(self._name(sign)) or "" if sign is not None else None

    def _candidates(self, conn: sqlite3.Connection, whose: Whose, f: Found) -> list[Lock]:
        """Every place of this request in which somebody else's thing is named."""
        s, person, out = f.steps[-1], self._asks(whose, f), []
        guest = person is None
        values = {str(p.value): name for p, name in _named(s)}
        for p, word in _named(s):
            if self._is_key(word):                              # whoever has somebody's key is that person, for the application and for us
                continue
            if isinstance(p.value, bool) or not isinstance(p.value, str | int | float) or p.where == "path" and p.at[0] < 2:
                continue
            tables = {t.name: t for t in self.plan.tables.values() if t.personal}
            number = whose.reads_a_number(p.value)
            if not number:                                      # a name, a title, an identifier that was drawn: it says itself what it is
                meant = list(tables.values())
            else:                                               # 7 is anything. The word before it says which, /users/v1/7 the one before that
                words = [word, *(reversed(s.path.split("/")[1:p.at[0]]) if p.where == "path" else ())]
                meant = [tables[name] for name in [next(filter(None, (self._about(w, tables) for w in words if w)), None)] if name]
                if not meant:                                   # /o/r/7/bill.pdf: no word says what 7 is, but only one kind of thing has a 7 that is called bill.pdf
                    meant = [t for t in tables.values() if whose.has_beside_it(t.name, p.value, values)]
            for t in meant:
                for column in _names_of(conn, t):
                    if t.refs.get(column) in tables:        # what it refers to is among them, and says the same
                        continue
                    if not number and whose._is_number(t.name, column):
                        continue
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
        if "without signing in" in f.how and "a page nobody has opened" not in f.how:
            out = [lock(kind="signed")]
        return out + [lock(kind="page")] if s.method == "GET" and _ANY not in self._route(s, None, {}) else out         # kept only if no honest visitor has opened it

    def _is_key(self, word: str) -> bool:
        return re.sub(r"\[\w*\]$", "", word).lower() in {k.strip().lower() for k in self.settings.get("ADF_DECOY__KEY_FIELDS", "").split(",") if k.strip()}

    def _about(self, word: str, tables: dict) -> str | None:
        """`creatorId` is a person: the database says so, where a column of that name refers to one. Otherwise by how the names look."""
        plain = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())
        said = Counter(to for t in self.plan.tables.values() for c, to in t.refs.items() if plain(c) == plain(word) and to in tables)
        return said.most_common(1)[0][0] if said else _table_of(re.sub(r"\[\w*\]$", "", word), tables)

    def _route(self, s: Sent, p, values: dict) -> str:
        """The address, with a star where a thing is named."""
        parts = [x for x in s.path.split("/") if x]
        there = self._values()
        star = lambda n, x: p is not None and p.where == "path" and str(n + 1) == _called(p, s.path) or re.fullmatch(r"\d+(\.0*)?", x) or x in there or _DRAWN.fullmatch(x)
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
                        if (s.signed or s.cookies) and not keys and not self._never_said_who(at):
                            continue                            # joined that day, and is not in these data
                        for x in some:
                            if x.kind in ("text", "digits") and s.status >= 500:
                                continue                        # their apostrophe was an error of the site, and is none with the lock
                            if x.method == s.method and fits(x.route, s.path) and apply([x], whose, s.method, s.path, s.query, s.body.encode("utf-8", "surrogateescape"), s.kind,
                                                                                       keys[-1] if keys and (s.signed or s.cookies) else None)[0]:
                                met[x] += 1
        return [x for x in some if not met[x]], {str(x): n for x, n in met.items()}, honest

    def _never_said_who(self, at: list[int]) -> bool:
        """Came, had no cookie yet, and neither signed in nor joined. memos gives a cookie to everybody, so that they have one says nothing."""
        return not self.sent[at[0]].cookies and not any(self.sent[i].signed or i in self.day.logins or any(table == self.plan.identity for table, _ in self.day.new.get(i, ())) for i in at)

    def _asked_through(self, locks: list[Lock], whose: Whose, f: Found) -> tuple[Sent, str, set[str]]:
        s = f.steps[-1]
        other, remark = apply(locks, whose, s.method, s.path, s.query, s.body.encode("utf-8", "surrogateescape"), s.kind, self._asks(whose, f))
        return (replace(s, path=other.path, query=other.query, body=other.body.decode("utf-8", "surrogateescape")), remark, set(other.said)) if other else (s, "", set())

    def _still(self, n: str, t) -> str:
        return f"it still {t.harm(n)} what is others', with the lock" if t.harm(n) else ""

    def _why_not(self, f: Found, wanted: list[Lock], out: Locked) -> str:
        if any(str(x) in out.in_the_way for x in wanted):
            return "honest visitors ask for others' things in the same way"
        if any(self._is_key(word) for _, word in _named(f.steps[-1])):
            return "it is asked with that person's own key, and whoever has it is them"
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
    out.me = out.me or (me_in(file) if file.exists() else {})
    known = {(x.kind, x.method, x.route, x.where, x.name, x.table, x.column) for x in out.locks}
    older = [x for x in before if (x.kind, x.method, x.route, x.where, x.name, x.table, x.column) not in known]
    kept, met, _ = smith._not_in_the_way(set(older)) if older else ([], {}, 0)
    out.in_the_way |= met
    out.locks = sorted([*out.locks, *kept], key=str)
    folder.mkdir(parents=True, exist_ok=True)
    smith.plan.save(folder / "plan.json")
    save(out.locks, file, out.me)
    return out
