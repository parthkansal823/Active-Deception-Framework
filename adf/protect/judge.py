"""
Who read other people's data? A judge that takes its time (semester 8)

    python -m adf.protect judge --site site --log site/logs/proxy.jsonl

A detector that has to decide before the answer leaves sees a request and nothing else. With own view nothing real leaves whether or not anybody is caught, so
the decision may come later, and look at what a session OBTAINED instead of what it looked like: it is hostile if its answers depended on private data of somebody else.

All requests in the log are made again, all sessions together and in their order, on copies of the application. Some copies have the same data, and show what differs by
itself. In each of the others half of the people have other private values, and no two people are in the same half (the codes of the breach report). Their own data must
accuse nobody. So for somebody who signed in only those copies count in which their data is as it was, and for every other person one of these has that person changed:
two different halves of the same size, neither contains the other. One pass judges everybody.

The copies go through the log in step. An injection may succeed in some of them and not in others, and then a row more or a password less is there for everybody who
comes later. So after every request that changed something the databases are compared as the answers are: a difference is held against whoever made it, and then put right, so that
nobody else is accused of it.

What is not held against anybody: values the site shows to everybody, pages declared to do so (decoy.public_pages), and data of up to MANY people on the pages that are declared
to show public values among others: looking somebody up is not reading the whole list.

The principle, that a copy with other data shows what an answer depends on, is TightLip's (Yumerefendi et al., NSDI 2007), for one program and inside the operating system.
"""

from __future__ import annotations

import contextlib
import itertools
import random
import re
import sqlite3
import tempfile
import time
import urllib.parse
from collections import defaultdict
from collections.abc import Collection, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from adf import nested
from adf.addresses import page_of, tidy
from adf.decoy.twin import _q
from adf.protect.breach import _SAME, _WORDS, Investigation, Sent, _otherwise, _short, _shows, _steady, _telling, _used_up, codes
from adf.protect.learn import _LATE
from adf.protect.site import Copy, free_ports, room
from adf.proxy.ownview import expand

#: c572aaf9-51a9-48ff-b0a8-6711a19eaa7b, 65f1c0a2b7e4d91f3a5b6c7d, 01J9ZK3V5T8Q2W4E6R7Y9XABCD: drawn by the program for each thing, and never the same again
_IDENTIFIER = re.compile(r"(?<![\w-])(?:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-f]{24}|[0-9A-HJKMNP-TV-Z]{26})(?![\w-])")
#: Of so many people may somebody get something on declared pages that show more than they are declared for.
MANY = 5
#: An application may answer first and write afterwards. A difference counts once it has stayed as it is for so long (seconds), and nobody is waited for longer than the second number.
SETTLED, AT_MOST = 1.0, 5.0
#: So often every copy is asked once more before a page is held against somebody (see _MORE_OF_THE_SAME in breach.py): twice, and twice more if it still is. After two times a list in one of two
#: orders was held against one visitor in 400 or so who opened it, after four against one in 80,000.
_ASKED_AGAIN = 2, 4


@dataclass
class Verdict:
    session: str
    requests: int
    accounts: list[str]
    of_others: list[int] = field(default_factory=list)          # its requests whose answer depended on somebody else, counted from 0
    changed: list[int] = field(default_factory=list)            # its requests that changed what is somebody else's (adf/protect/retest.py, judge_day)
    looked_up: list[int] = field(default_factory=list)          # the same on a page declared to show public values among others
    people_looked_up: int = 0                                   # at least so many people that was
    unclear: list[int] = field(default_factory=list)            # somebody who was not signed in gave an account another password. Was it theirs? The log does not say
    in_vain: list[int] = field(default_factory=list)            # its requests that were refused, or changed nothing and were answered with nothing of what is stored
    unsure: int = 0                                             # answers that could not be compared
    unlike: int = 0                                             # answered with another status than in the log

    @property
    def harmful(self) -> list[int]:
        return sorted({*self.of_others, *self.changed})

    @property
    def hostile(self) -> bool:
        return bool(self.of_others or self.changed)

    def allowed(self) -> None:
        """It is their work, or the owner of the site has said so."""
        self.of_others.clear()
        self.changed.clear()


def _once(conn: sqlite3.Connection, plan) -> set[tuple[str, str]]:
    """(table, column) of what only one person can have: what the database says is unique by itself, and the names by which people sign in, which some programs look up before they write."""
    out = {(plan.identity, c) for c, kind in plan.tables[plan.identity].kinds.items() if kind in ("username", "email")}
    for t in filter(lambda t: t.personal, plan.tables.values()):
        for _, index, unique, *_ in conn.execute(f"PRAGMA index_list({_q(t.name)})").fetchall():
            columns = [c for *_, c in conn.execute(f"PRAGMA index_info({_q(index)})")]
            out |= {(t.name, columns[0])} if unique and len(columns) == 1 and columns[0] else set()
    return out


def _plain(text: str) -> str:
    return " ".join(filter(None, _WORDS.split(text)))[:80]


def stored(conn: sqlite3.Connection) -> set[str]:
    """Everything a site can show from its database that is not a small number."""
    out: set[str] = set()
    for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%'").fetchall():
        for c in [c[1] for c in conn.execute(f"PRAGMA table_info({_q(t)})")]:
            out |= {_plain(str(v)) for (v,) in conn.execute(f"SELECT DISTINCT {_q(c)} FROM {_q(t)} WHERE typeof({_q(c)}) = 'text' OR typeof({_q(c)}) IN ('integer', 'real') AND abs({_q(c)}) >= 1000")}
    return {v for v in out if len(v) >= 2}


def shows(pieces: tuple[int, dict[str, list[str]]], texts: set[str], typed: str) -> bool:
    """Is there anything in this answer that is stored and was not typed by whoever asked?"""
    status, places = pieces
    if status >= 400:
        return False
    if "file" in places:
        return True
    typed = _spaced(typed) + _spaced(re.sub(r"[/=&+]", " ", urllib.parse.unquote(typed)))          # /users/asha/orders and q=asha as well
    for words in places.values():
        words = list(filter(None, words))
        found = {" ".join(words)[:80], *(" ".join(words[i:i + n]) for n in range(1, 5) for i in range(len(words) - n + 1))} & texts
        if any(f" {x} " not in typed for x in found):
            return True
    return False


def _stop(copy) -> None:
    with contextlib.suppress(Exception):                    # it did not start, and that has been told already
        copy.result().stop()


def _the_same(a, b) -> bool:
    """Nothing that `_pieces` looks at is different."""
    return a.status_code == b.status_code and a.content == b.content and a.headers.get("content-type") == b.headers.get("content-type")


def _spaced(text: str) -> str:
    return f" {' '.join(filter(None, _WORDS.split(text)))} "


def _moment(text: str) -> float:
    with contextlib.suppress(ValueError):
        return datetime.fromisoformat(re.sub(r" (?=[+-]\d\d:)", "", text)).replace(tzinfo=None).timestamp()
    try:
        t = float(text)
    except ValueError:
        return float("nan")
    while t > 1e11:                             # thousandths, millionths
        t /= 1000
    return t


def _same_but_for_the_clock(a: object, b: object) -> bool:
    """One copy may write the time on the other side of a second. That says when, not whose data it was. Times further apart may be somebody's appointment."""
    if isinstance(a, int | float) and isinstance(b, int | float):
        return a == b or min(a, b) > 1.6e9 and abs(_moment(str(a)) - _moment(str(b))) <= 60
    if not (isinstance(a, str) and isinstance(b, str)) or _LATE.sub("T", a) != _LATE.sub("T", b):
        return a == b
    return all(abs(_moment(x[0]) - _moment(y[0])) <= 60 for x, y in zip(_LATE.finditer(a), _LATE.finditer(b), strict=True))


def _speaks_of(word: str, table: str) -> bool:
    """`word` in small letters only: "item", "items" and "itemid" are about items, and "maintenance" about maintenance_entries."""
    plain, word = re.sub(r"[^a-z]", "", table.lower()), word.removesuffix("id")
    return bool(word) and (plain.rstrip("s")[:5] == word.rstrip("s")[:5] or len(word) > 3 and word in plain)


def _values_of(s: Sent) -> Iterator[str]:
    """What stands in the fields of a body."""
    try:
        waiting = [nested.loads(s.body)]
    except ValueError:
        waiting = [v for _, v in urllib.parse.parse_qsl(s.body)]
    while waiting:
        x = waiting.pop()
        if isinstance(x, (dict, list)):
            waiting += x.values() if isinstance(x, dict) else x
        elif x not in (None, "") and not isinstance(x, bool):
            yield str(x)


def _as_answered(settings: dict[str, str]) -> dict[str, str]:
    """`learn` lists every page (`=/page`) that may show something of others. If the owner has said no to all of it, or nobody was asked, nothing of others is to be seen there, and the
    first person read there is one too many: a patient who opened five records of others was in order (2026-12-30)."""
    rules = [r.strip() for name in ("ADF_DECOY__SHARED_ROWS", "ADF_DECOY__MEMBER_ROWS") for r in settings.get(name, "").split(",") if r.strip()]
    pages = [p for p in map(str.strip, settings.get("ADF_DECOY__PUBLIC_PAGES", "").split(",")) if p]
    return settings | {"ADF_DECOY__PUBLIC_PAGES": ", ".join(p for p in pages if not p.startswith("=") or any("@" not in r or r.partition("@")[2] == p[1:] for r in rules))}


class Declared:
    """The pages that show something to everybody."""

    def __init__(self, pages: str, closed: str = "") -> None:
        self.whole, self.among, self.closed = set(), [], {page_of(p.strip()) for p in closed.split(",") if p.strip()}
        for page in filter(None, expand(pages)):
            only_may, path = page.startswith("="), page.lstrip("=").partition(":")[0]
            if "{" in path or only_may:
                self.among.append(re.compile(r"[\w.@-]+".join(map(re.escape, re.split(r"\{\w+\}", tidy(path)))), re.I))
            else:
                self.whole.add(page_of(path))

    def shows(self, s: Sent) -> bool:
        return s.method == "GET" and not s.query and page_of(s.path) in self.whole

    def shows_among_others(self, s: Sent) -> bool:
        return s.method == "GET" and not s.query and page_of(s.path) not in self.closed and any(p.fullmatch(tidy(s.path)) for p in self.among)


class Judge(Investigation):
    def __init__(self, site, learnt, sent: list[Sent], *, seed: int, settings: dict[str, str] | None = None, **more) -> None:
        super().__init__(site, learnt, sent, seed=seed, times=2, **more)
        said = settings if settings is not None else _as_answered(learnt.finish())
        self.declared = Declared(said.get("ADF_DECOY__PUBLIC_PAGES", ""), said.get("ADF_DECOY__CLOSED_PAGES", ""))
        self.keys = {k.strip().lower() for k in said.get("ADF_DECOY__KEY_FIELDS", "").split(",") if k.strip()}

    def _typed(self) -> str:
        return ""                               # what one of them typed may be somebody else's secret

    def _who_is_who(self, by_name: dict) -> list:
        """For every session by itself."""
        self.own, self.accounts, self.borrowed, self.posed_as = set(), defaultdict(list), {}, []
        entered, tricked = defaultdict(set), set()
        for i, s in enumerate(self.sent):
            if i in self.logins and s.came_in:
                if (k := self.logins[i]) is None:
                    tricked.add(s.session)
                else:
                    entered[s.session].add(k)
                    if not self.accounts[s.session]:            # a second name may have been got here
                        self.accounts[s.session].append(k)
            if self.keys and not self.accounts[s.session] and (k := self._key_of(s)) is not None:
                self.accounts[s.session].append(k)              # another program of theirs, with their key instead of the password
            if s.claims and (k := self._claimed(s, by_name)) is not None and k not in entered[s.session] and s.session not in tricked:
                self.borrowed[i] = k
        return list(set().union(*entered.values()))

    def _key_of(self, s: Sent) -> object:
        for name, v in urllib.parse.parse_qsl(s.query):
            if name.lower() in self.keys:
                for t, _, row in self.people.of_value.get(v, ()):
                    if t == self.plan.identity:
                        return self.people.owner[t][row]
        return None

    def _changed(self, cells: set) -> set:
        if id(cells) not in self._who_changed:
            self._who_changed[id(cells)] = {self.unit_of[c] for c in cells}
        return self._who_changed[id(cells)]

    def _has_another(self, key: object, cells: set) -> bool:
        return self._unit(key) in self._changed(cells)

    def _words_in(self, s: Sent, cells: set, seed: int) -> tuple[str, str, str]:
        """In a copy where their data is different they type the different values. That copy says nothing about them, but what they write there is seen by others."""
        said = tuple(_IDENTIFIER.sub(lambda m: self._called_here.get(m[0], m[0]), x) for x in (s.path, s.query, s.body)) if self._called_here else (s.path, s.query, s.body)
        for k in self.accounts.get(s.session, ()):
            if (k := self._unit(k)) not in self._changed(cells):
                continue
            if (k, seed) not in self._instead:
                other, out = self._other(seed), {}
                for cell in self.units[k]:
                    if isinstance(v := self.values[cell], str) and len(v) >= 4 and v not in self._of_several() and isinstance(new := other[cell], str):
                        out |= {v: new, urllib.parse.quote(v, safe=""): urllib.parse.quote(new, safe=""), urllib.parse.quote_plus(v): urllib.parse.quote_plus(new)}
                self._instead[k, seed] = out, re.compile("|".join(map(re.escape, sorted(out, key=len, reverse=True))) or r"(?!)")
            out, pattern = self._instead[k, seed]
            said = tuple(pattern.sub(lambda m, out=out: out[m[0]], x) for x in said)
        return said

    def _of_several(self) -> set[str]:
        """What more than one of them has is nobody's word. Homebox writes down for everybody that they are a `user`, and `username` became something else with it (2026-12-31)."""
        if not hasattr(self, "_several"):
            whose: dict[str, object] = {}
            self._several = {v for cell, unit in self.unit_of.items() if isinstance(v := self.values.get(cell), str) and whose.setdefault(v, unit) != unit}
        return self._several

    # -- applications that give everything a random identifier ----------------------------

    def _identifiers(self, at_first: dict) -> None:
        """What somebody has made on that day is called differently here, and the next thing they ask for is that. Numbers are given in turn, and come out the same."""
        self._called_here: dict[str, str] = {}              # in the log -> on the copies
        self._made: list[tuple[str, str, str]] = []         # session, table, identifier: made here, and not asked for yet
        with contextlib.closing(sqlite3.connect(self.source)) as conn:
            columns = {t.name: [c[1] for c in conn.execute(f"PRAGMA table_info({_q(t.name)})")].index(t.key) for t in self.plan.tables.values() if t.key != "rowid"}
        self._key_at = {t: n for t, n in columns.items() if at_first.get(t) and all(isinstance(row[n], str) and _IDENTIFIER.fullmatch(row[n]) for row in at_first[t].values())}
        self._there = {row[n] for t, n in self._key_at.items() for row in at_first[t].values()}

    def _memberships(self, store) -> None:
        """Who is in which household, and where that stands: (table, column of the person, column of the household)."""
        self.joined: dict[object, list[tuple[int, object]]] = defaultdict(list)             # person -> (request, the household they were put into by one of its members)
        self.met: dict[object, list[tuple[int, object, str]]] = defaultdict(list)           # member -> (request, who was put into their household, the session that did it)
        self._where_members = []
        with contextlib.closing(sqlite3.connect(self.source)) as conn:
            for t in self.plan.tables.values():
                if t.members:
                    table, who, what = re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups()
                    columns = [c[1] for c in conn.execute(f"PRAGMA table_info({_q(table)})")]
                    self._where_members.append((table, columns.index(who), columns.index(what)))
        self._inside = self._members(store)

    def _members(self, store) -> set[tuple[str, object, object]]:
        return {(t, row[who], row[what]) for t, who, what in self._where_members for row in store.rows([t]).get(t, {}).values()}

    def _who_joined(self, i: int, s: Sent, store) -> None:
        """Whoever is made a member by somebody else is shown that household's things from then on, and has done nothing for it. In Homebox 0.25.0 anybody could do that to anybody (CVE-2026-48974),
        and the victims were called attackers by us. Whoever does it gains nothing here: what they are shown of the new member is still somebody else's."""
        if not self._where_members:
            return
        before, self._inside = self._inside, self._members(store)
        mine = {self._unit(k) for k in self.accounts.get(s.session, ())}
        for t, person, house in self._inside - before:
            its = {self._unit(q) for u, q, h in before if (u, h) == (t, house)}
            if its & mine and self._unit(person) not in mine:       # by somebody who is in it
                self.joined[person].append((i, *(its & mine)))
                for q in {q for u, q, h in before if (u, h) == (t, house)}:             # and the other members see a new name in their list
                    self.met[q].append((i, self._unit(person), s.session))

    #: Identifiers that were drawn to name nothing (adf/protect/lock.py). They are no thing that is called otherwise here.
    nobodys: frozenset[str] = frozenset()

    def _made_now(self, s: Sent, rows: dict, enters: bool) -> None:
        """What is written down when somebody signs in is not a thing they have made."""
        for t, n in self._key_at.items():
            new = [row[n] for row in rows.get(t, {}).values() if row[n] not in self._there]
            self._there.update(new)
            self._made += [(s.session, t, k) for k in new if not enters]

    def _find_out(self, s: Sent) -> None:
        """Identifiers that stand nowhere here: the thing of that kind which this visitor made last, or somebody else did."""
        parts = [p for p in s.path.split("/") if p]
        for m in dict.fromkeys(_IDENTIFIER.findall(s.text())) if self._made else ():
            if m in self._there or m in self._called_here or m in self.nobodys:
                continue
            at = next((i for i, p in enumerate(parts) if p == m), 0)
            said = re.sub(r"[^a-z]", "", (parts[at - 1] if at else next(iter(re.findall(rf'"(\w+)"\s*:\s*"{m}"', s.body)), "")).lower())
            about = lambda t, said=said: _speaks_of(said, t)
            best = max((x for x in self._made if about(x[1])), key=lambda x: (x[0] == s.session, self._made.index(x)), default=None) or next((x for x in reversed(self._made) if x[0] == s.session), None)
            if best:
                self._called_here[m] = best[2]
                self._made.remove(best)

    # -- all copies in step --------------------------------------------------------------

    def _in_step(self, worlds: list[tuple[set, int]]) -> tuple[list[list], list[set]]:
        """(for each request what every copy answered, for each request the copies in which it left something else behind)"""
        self.copies, ports = len(worlds), free_ports(len(worlds))
        for s in {seed for _, seed in worlds} | {self.seed}:
            self._other(s)
        folders = [self.folder / f"w{k}" for k in range(len(worlds))]

        def start(k: int) -> Copy:
            folders[k].mkdir()
            self._database(*worlds[k], folders[k] / "world.sqlite")
            return Copy(self.site, folders[k] / "world.sqlite", self.plan, ports[k])
        answers, left, copies, runs = [], [], [], []
        with ThreadPoolExecutor(len(worlds)) as pool:
            try:
                started = [pool.submit(start, k) for k in range(len(worlds))]
                for f in started:
                    copies.append(f.result())
                runs = [self._one_by_one(c.url, *w) for c, w in zip(copies, worlds, strict=True)]
                with contextlib.ExitStack() as opened:
                    stores = [opened.enter_context(contextlib.closing(c.store())) for c in copies]
                    self.tables = stores[0].tables()
                    at_first = [s.rows(self.tables) for s in stores]    # one after the other: threads that read row by row wait for each other, a thousand times longer
                    #: what is meant to be different: the values each copy started with, wherever they are not those of the first
                    meant = [{(t, r, n) for t, rows in here.items() for r, row in rows.items() for n, v in enumerate(row) if v != at_first[0][t].get(r, row)[n]} for here in at_first]
                    #: words that stand in the copies with other data and in no table of the first one
                    self.invented = set().union(*(_telling(self._other(seed).values()) for seed in {seed for cells, seed in worlds if cells})) - _telling(v for rows in at_first[0].values() for row in rows.values() for v in row)
                    version = [x.version() for x in stores]
                    self.draws: set = set()                 # (table, column) each copy fills in for itself
                    self.wrote: set[int] = set()            # requests that changed something
                    self.later: dict[int, list[list]] = {}  # request -> what every copy answered when it was asked again
                    self.too_fast: set[int] = set()         # requests that a copy refused because there were too many
                    self._identifiers(at_first[0])
                    self._memberships(stores[0])
                    cookie = self.learnt.login.get("called", "") if self.learnt.login and self.learnt.login.get("gives") == "cookie" else ""
                    self._begin(copies, stores, at_first)
                    for i, s in enumerate(self.sent):
                        room()
                        if self._next(i):
                            version = [x.version() for x in stores]
                        if [x.version() for x in stores] != version:            # written after the last answer: nobody's evidence, but all copies start from the same
                            self._put_right(stores, meant)
                            version = [x.version() for x in stores]
                        if self._key_at:
                            self._find_out(s)
                        said = list(pool.map(next, runs))
                        if slow := next((r for r in said if r.status_code == 429), None):
                            self.too_fast.add(i)                                # that speaks of how fast we ask, and each copy counts for itself: no evidence of anything
                            said = [slow] * len(said)
                        answers.append(said := [r if k == 0 or not _the_same(said[0], r) else said[0] for k, r in enumerate(said)])     # kept once: a day of a shop took 5 GB
                        theirs = {k for k, (cells, _) in enumerate(worlds) if self._changed(cells) & set(map(self._unit, self.accounts.get(s.session, ())))}
                        if s.method == "GET" and any(said[k] is not said[0] for k in range(_SAME, len(said)) if k not in theirs) and self._tell(said, theirs):
                            later = []
                            while len(later) < _ASKED_AGAIN[0] or len(later) < _ASKED_AGAIN[1] and self._tell(said, theirs, later):
                                later.append(list(pool.map(lambda r: r.send(True), runs)))
                            if all(r.status_code != 429 for more in later for r in more) and not _used_up(said[0], [more[:_SAME] for more in later]):
                                self.later[i] = later
                        now = [x.version() for x in stores]
                        if now == version and s.method not in ("GET", "HEAD", "OPTIONS"):
                            time.sleep(0.03)                                    # one of them will have begun to write by then, and it is waited for the others
                            now = [x.version() for x in stores]
                        if now != version:
                            self.wrote.add(i)
                        self._answered(i, now != version)
                        #: where this visitor's own data are different, so is what they write: `theirs`
                        enters = i in self.logins and s.came_in or bool(cookie) and f"{cookie}=" in said[0].headers.get("set-cookie", "")
                        left.append(self._put_right(stores, meant, theirs, enters) if now != version else set())
                        if now != version and self._key_at:
                            self._made_now(s, stores[0].rows(list(self._key_at)), enters)
                        if now != version:
                            self._who_joined(i, s, stores[0])
                        version = [x.version() for x in stores]
            finally:
                for r in runs:
                    with contextlib.suppress(ValueError):               # one of them failed while this one was still asking: that failure is the one to be told
                        r.close()
                list(pool.map(_stop, started))                          # all at once: one after the other took a third of the time of a small test
        return answers, left

    def _tell(self, said: list, theirs: Collection[int], later: Collection[list] = ()) -> bool:
        """Would these answers be held against the visitor, and might it be chance? Then they are asked for again. `later`: what was said when they were. A page that shows what was made up for one
        copy needs no second look: that was four pages of ten in memos, and the judge took twice as long for it."""
        first, noise, loose = _steady([*said[:_SAME], *(r for more in later for r in more[:_SAME])])
        for k, r in enumerate(said):
            if k >= _SAME and k not in theirs and r is not said[0] and all((places := _otherwise(first, more[k], noise, loose)) for more in (*later, said)) and not _shows(r, places, loose, self.invented):
                return True
        return False

    # adf/protect/retest.py does something at these three moments

    def _begin(self, copies: list[Copy], stores: list, at_first: list[dict]) -> None:
        """All copies are there, and nobody has asked them anything."""

    def _next(self, i: int) -> bool:
        """Before a request is made. True if the databases were changed for it."""
        return False

    def _answered(self, i: int, wrote: bool) -> None:
        """After it was answered, and before the copies are made the same again."""

    def _tells(self, rows: list, k: int, t: str, r: int, n: int | None) -> bool:
        """Is this difference between copy `k` and the first more than something each copy draws for itself, or the time?"""
        return (t, n) not in self.draws and (n is None or not _same_but_for_the_clock(rows[0][t][r][n], rows[k][t][r][n]))

    def _differing(self, stores: list, meant: list[set], theirs: Collection[int]) -> tuple[list, list[set]]:
        """What every copy holds, and where that is not what the first has. Some applications answer before they have written everything down. On a busy machine one copy was behind the others at that
        moment, and an honest visitor of the shop was called hostile for it (2026-12-30). So a difference is looked at again until it stays."""
        began = since = time.monotonic()
        before = None
        while True:
            rows = [s.rows(self.tables) for s in stores]
            differs = [{(t, r, n) for t, there in rows[0].items() for r in there.keys() | here[t].keys()
                        for n in ([None] if r not in there or r not in here[t] else [n for n, (a, b) in enumerate(zip(there[r], here[t][r], strict=True)) if a != b and (t, r, n) not in no_matter])}
                       for here, no_matter in zip(rows, meant, strict=True)]
            now = time.monotonic()
            if differs != before:
                before, since = differs, now
            if now - since > SETTLED or now - began > AT_MOST or not any(self._tells(rows, k, *cell) for k, d in enumerate(differs) if k not in theirs for cell in d):
                return rows, differs
            time.sleep(0.03)

    def _put_right(self, stores: list, meant: list[set], theirs: Collection[int] = (), enters: bool = False) -> set[int]:
        """Which copies have come to hold something else than the first, beyond what they are meant to. They are given what the first has. But whoever signs in is given another token by each copy,
        and many applications keep it in their database (Homebox, Django). There it has to stay, or every other copy refuses all that follows, and refusals prove nothing against anybody (2026-12-31)."""
        (rows, differs), out = self._differing(stores, meant, theirs), set()
        for d in differs[1:_SAME]:
            self.draws |= {(t, n) for t, _, n in d}
        if enters:
            drawn = {cell for d in differs[1:_SAME] for cell in d if cell[2] is not None}
            for k in range(1, len(meant)):
                meant[k] |= drawn
                differs[k] -= drawn
        touched, should = sorted({t for d in differs for t, _, _ in d}), lambda k, t, r: tuple(
            rows[k][t][r][n] if (t, r, n) in meant[k] and r in rows[k][t] else v for n, v in enumerate(rows[0][t][r]))
        for k, d in enumerate(differs):
            if k >= _SAME and any(self._tells(rows, k, *cell) for cell in d):
                out.add(k - _SAME)
            # what each copy draws for itself is no evidence, but it is made the same too: the answer to a riddle has to be right in all of them or in none
            if touched:
                stores[k].put({(t, r): should(k, t, r) if r in rows[0][t] else None for t, r, _ in d}, lambda t, k=k: {r: should(k, t, r) for r in rows[0][t]}, touched)
        return out

    def _taken(self, i: int, s: Sent) -> object:
        """The one person who has already what this refused request wanted for itself: a name or an address that the database allows only once."""
        if s.method not in ("POST", "PUT", "PATCH") or self.first[i][0] < 400 or i in self.logins:
            return None
        wanted = {x.lower() for x in _values_of(s)}
        whose = {self.unit_of.get((t, c, r)) for t, c in self.once for r, k in self.people.owner.get(t, {}).items() if str(self.values.get((t, c, r), "")).lower() in wanted} - {None}
        return whose.pop() if len(whose) == 1 else None

    def judge(self) -> list[Verdict]:
        began, self._who_changed, self._instead = time.monotonic(), {}, {}
        with tempfile.TemporaryDirectory(prefix="adf-judge-") as d:
            self.folder = Path(d)
            self._read()
            with contextlib.closing(sqlite3.connect(self.source)) as conn:
                texts = stored(conn)
                self.once = _once(conn, self.plan)
            units = sorted(self.units, key=str)
            m, by = codes(units, random.Random(self.seed))
            worlds = [{cell for cell, u in self.unit_of.items() if g in by[u]} for g in range(m)]
            answers, left = self._in_step([(set(), self.seed)] * _SAME + [(cells, self.seeds[1]) for cells in worlds])
            first, *rest = zip(*answers, strict=True)
            again, changed = rest[:_SAME - 1], rest[_SAME - 1:]
            self._compare(first, again, {i: [r for more in later for r in more[:_SAME]] for i, later in self.later.items()})
            self.pages = list(first)                    # as the day went on: with what had been changed by then
            who = self.plan.tables[self.plan.identity]
            #: Whoever signed in has another password in these copies, since theirs is not in the log, unless the site keeps it as it is: (person, column) -> what stood there
            self.stand_ins = {(k, f"{who.name}.{c}"): str(v) for r, k in self.people.owner[who.name].items() if k in self._signs_in() for c, kind in who.kinds.items() if kind == "password" and k not in self._as_stored()
                              if (v := self._other(self.seed).get((who.name, c, r))) is not None}
            differs = [self._differs(w, first) for w in changed]
            for i, later in self.later.items():                     # what somebody's data have done to an answer they do each time
                for g, there in enumerate(differs):
                    for more in later:
                        now = _otherwise(self.first[i], more[_SAME + g], self.noise[i], self.loose[i])
                        there[i] = there[i] & now or (there[i] | now if there[i] and now and ("*",) in there[i] | now else set())
        self.unlike_the_log = [i for i, s in enumerate(self.sent) if s.status and first[i].status_code != s.status]
        self.seconds, self.people_there = time.monotonic() - began, len(units)
        unlike = set(self.unlike_the_log)
        out, count, met = {}, defaultdict(itertools.count), defaultdict(set)
        #: What each of them has written down that day. Whoever reads their own new address has not asked in vain, although it stood nowhere in the morning: the buyers of the shop did, no lesson
        #: counted it, and 19 of 1,296 honest visitors were moved for having three things of their own (2026-12-31)
        brought: dict[str, set[str]] = defaultdict(set)
        for i, s in enumerate(self.sent):
            v = out.setdefault(s.session, Verdict(s.session, 0, [self._called(k) for k in self.accounts.get(s.session, ())]))
            n = next(count[s.session])
            v.requests = n + 1
            v.unsure += "*" in self.noise[i]
            v.unlike += i in unlike
            if i not in self.wrote and not (i in self.logins and s.came_in) and not shows(self.first[i], texts | brought[s.session], s.text()):
                v.in_vain.append(n)
            if i in self.wrote and self.first[i][0] < 400 and s.method != "GET":
                brought[s.session] |= {x for x in map(_plain, _values_of(s)) if len(x) >= 4}
            whose = self.accounts.get(s.session, ())
            mine = {self._unit(k) for k in whose} | {u for k in whose for at, u in self.joined.get(k, ()) if at < i} | {u for k in whose for at, u, by_whom in self.met.get(k, ()) if at < i and by_whom != s.session}
            counts = [g for g in range(m) if not any(g in by.get(u, ()) for u in mine)]
            v.unsure += not counts                                  # in two households, and no copy left in which both are as they were
            told = left[i] & set(counts) | {g for g in counts if differs[g][i]}
            if told and told <= (theirs := by.get(self._taken(i, s), frozenset())):
                # "This name is taken" is what everybody hears who chooses one, and it is one yes or no about one person. Whoever asks that of many is looking for something
                v.looked_up.append(n)
                met[s.session].add(frozenset(theirs & set(counts)))
                v.people_looked_up = len(met[s.session])
                if v.people_looked_up <= MANY:
                    continue
            if left[i] & set(counts):
                v.of_others.append(n)
                continue
            if not any(differs[g][i] for g in counts) or self.declared.shows(s):
                continue
            if self.declared.shows_among_others(s):
                # two places that change with different halves belong to different people: at least so many they were
                v.looked_up.append(n)
                met[s.session] |= {frozenset(g for g in counts if p in differs[g][i]) for g in counts for p in differs[g][i]}
                v.people_looked_up = len(met[s.session])
                if v.people_looked_up <= MANY:
                    continue
            v.of_others.append(n)
        return list(out.values())


def lines(verdicts: list[Verdict]) -> list[str]:
    out = []
    for v in sorted(verdicts, key=lambda v: not v.hostile):
        who = f" ({', '.join(v.accounts)})" if v.accounts else ""
        did = [f"answers to requests {_short(v.of_others)} of {v.requests} depended on private data of others"] if v.of_others else []
        did += [f"requests {_short(v.changed)} of {v.requests} changed what is others'"] if v.changed else []
        out.append(f"{'HOSTILE' if v.hostile else 'ok     '}  {v.session}{who}: " + (" and ".join(did) or f"{v.requests} requests, nothing of others")
                   + (f". They gave an account another password without being signed in (request {_short(v.unclear)}): whether it was their own is not in the log" if v.unclear else "")
                   + (f". NOT CERTAIN: {v.unlike} of them were answered differently than in the log" if v.unlike and not v.hostile else "")
                   + (f". NOT COMPARED: {v.unsure}, which two copies with the same data answered differently" if v.unsure and not v.hostile else ""))
    if blind(verdicts):
        out.append(BLIND)
    return out


#: Homebox, 2026-12-31: every copy but the first refused all that came after the sign-in, and the judge said of each visitor that they had got nothing of others.
BLIND = ("WARNING: this result means nothing. More than a fifth of the requests were answered otherwise than on that day, or not alike by copies that hold the same. "
         "Look whether they keep somebody signed in, and whether a limit on requests stops them.")


def blind(verdicts: list[Verdict]) -> bool:
    """More than a fifth of all requests could not be compared, or were answered otherwise than on that day."""
    return 5 * max(sum(v.unsure for v in verdicts), sum(v.unlike for v in verdicts)) > sum(v.requests for v in verdicts)
