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
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from adf.decoy.twin import _q
from adf.protect.breach import _SAME, _WORDS, Investigation, Sent, _drawn, _pieces, _short, codes
from adf.protect.learn import _LATE
from adf.protect.site import Copy, free_ports
from adf.proxy.ownview import expand

#: Of so many people may somebody get something on declared pages that show more than they are declared for.
MANY = 5
#: An application may answer first and write afterwards. A difference counts once it has stayed as it is for so long (seconds), and nobody is waited for longer than the second number.
SETTLED, AT_MOST = 1.0, 5.0


@dataclass
class Verdict:
    session: str
    requests: int
    accounts: list[str]
    of_others: list[int] = field(default_factory=list)          # its requests whose answer depended on somebody else, counted from 0
    looked_up: list[int] = field(default_factory=list)          # the same on a page declared to show public values among others
    people_looked_up: int = 0                                   # at least so many people that was
    in_vain: list[int] = field(default_factory=list)            # its requests that were refused, or changed nothing and were answered with nothing of what is stored
    unsure: int = 0                                             # answers that could not be compared
    unlike: int = 0                                             # answered with another status than in the log

    @property
    def hostile(self) -> bool:
        return bool(self.of_others)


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


def _as_answered(settings: dict[str, str]) -> dict[str, str]:
    """`learn` lists every page (`=/page`) that may show something of others. If the owner has said no to all of it, or nobody was asked, nothing of others is to be seen there, and the
    first person read there is one too many: a patient who opened five records of others was in order (2026-12-30)."""
    rules = [r.strip() for name in ("ADF_DECOY__SHARED_ROWS", "ADF_DECOY__MEMBER_ROWS") for r in settings.get(name, "").split(",") if r.strip()]
    pages = [p for p in map(str.strip, settings.get("ADF_DECOY__PUBLIC_PAGES", "").split(",")) if p]
    return settings | {"ADF_DECOY__PUBLIC_PAGES": ", ".join(p for p in pages if not p.startswith("=") or any("@" not in r or r.partition("@")[2] == p[1:] for r in rules))}


class Declared:
    """The pages that show something to everybody."""

    def __init__(self, pages: str, closed: str = "") -> None:
        self.whole, self.among, self.closed = set(), [], set(filter(None, map(str.strip, closed.split(","))))
        for page in filter(None, expand(pages)):
            only_may, path = page.startswith("="), page.lstrip("=").partition(":")[0]
            if "{" in path or only_may:
                self.among.append(re.compile(r"[\w.@-]+".join(map(re.escape, re.split(r"\{\w+\}", path)))))
            else:
                self.whole.add(path)

    def shows(self, s: Sent) -> bool:
        return s.method == "GET" and not s.query and s.path in self.whole

    def shows_among_others(self, s: Sent) -> bool:
        return s.method == "GET" and not s.query and s.path not in self.closed and any(p.fullmatch(s.path) for p in self.among)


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
        return key in self._changed(cells)

    def _words_in(self, s: Sent, cells: set, seed: int) -> tuple[str, str, str]:
        """In a copy where their data is different they type the different values. That copy says nothing about them, but what they write there is seen by others."""
        said = s.path, s.query, s.body
        for k in self.accounts.get(s.session, ()):
            if k not in self._changed(cells):
                continue
            if (k, seed) not in self._instead:
                other, out = self._other(seed), {}
                for cell in self.units[k]:
                    if isinstance(v := self.values[cell], str) and len(v) >= 4 and isinstance(new := other[cell], str):
                        out |= {v: new, urllib.parse.quote(v, safe=""): urllib.parse.quote(new, safe=""), urllib.parse.quote_plus(v): urllib.parse.quote_plus(new)}
                self._instead[k, seed] = out, re.compile("|".join(map(re.escape, sorted(out, key=len, reverse=True))) or r"(?!)")
            out, pattern = self._instead[k, seed]
            said = tuple(pattern.sub(lambda m, out=out: out[m[0]], x) for x in said)
        return said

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
                    version = [x.version() for x in stores]
                    self.draws: set = set()                 # (table, column) each copy fills in for itself
                    self.wrote: set[int] = set()            # requests that changed something
                    self._begin(copies, stores, at_first)
                    for i, s in enumerate(self.sent):
                        if self._next(i):
                            version = [x.version() for x in stores]
                        if [x.version() for x in stores] != version:            # written after the last answer: nobody's evidence, but all copies start from the same
                            self._put_right(stores, meant)
                            version = [x.version() for x in stores]
                        said = list(pool.map(next, runs))
                        answers.append([r if k == 0 or not _the_same(said[0], r) else said[0] for k, r in enumerate(said)])     # kept once: a day of a shop took 5 GB
                        now = [x.version() for x in stores]
                        if now == version and s.method not in ("GET", "HEAD", "OPTIONS"):
                            time.sleep(0.03)                                    # one of them will have begun to write by then, and it is waited for the others
                            now = [x.version() for x in stores]
                        if now != version:
                            self.wrote.add(i)
                        self._answered(i, now != version)
                        #: where this visitor's own data are different, so is what they write
                        theirs = {k for k, (cells, _) in enumerate(worlds) if self._changed(cells) & set(self.accounts.get(s.session, ()))}
                        left.append(self._put_right(stores, meant, theirs) if now != version else set())
                        version = [x.version() for x in stores]
            finally:
                for r in runs:
                    with contextlib.suppress(ValueError):               # one of them failed while this one was still asking: that failure is the one to be told
                        r.close()
                list(pool.map(_stop, started))                          # all at once: one after the other took a third of the time of a small test
        return answers, left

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

    def _put_right(self, stores: list, meant: list[set], theirs: Collection[int] = ()) -> set[int]:
        """Which copies have come to hold something else than the first, beyond what they are meant to. They are given what the first has."""
        (rows, differs), out = self._differing(stores, meant, theirs), set()
        for d in differs[1:_SAME]:
            self.draws |= {(t, n) for t, _, n in d}
        touched, should = sorted({t for d in differs for t, _, _ in d}), lambda k, t, r: tuple(
            rows[k][t][r][n] if (t, r, n) in meant[k] and r in rows[k][t] else v for n, v in enumerate(rows[0][t][r]))
        for k, d in enumerate(differs):
            if k >= _SAME and any(self._tells(rows, k, *cell) for cell in d):
                out.add(k - _SAME)
            # what each copy draws for itself is no evidence, but it is made the same too: the answer to a riddle has to be right in all of them or in none
            if touched:
                stores[k].put({(t, r): should(k, t, r) if r in rows[0][t] else None for t, r, _ in d}, lambda t, k=k: {r: should(k, t, r) for r in rows[0][t]}, touched)
        return out

    def judge(self) -> list[Verdict]:
        began, self._who_changed, self._instead = time.monotonic(), {}, {}
        with tempfile.TemporaryDirectory(prefix="adf-judge-") as d:
            self.folder = Path(d)
            self._read()
            with contextlib.closing(sqlite3.connect(self.source)) as conn:
                texts = stored(conn)
            units = sorted(self.units, key=str)
            m, by = codes(units, random.Random(self.seed))
            worlds = [{cell for cell, u in self.unit_of.items() if g in by[u]} for g in range(m)]
            answers, left = self._in_step([(set(), self.seed)] * _SAME + [(cells, self.seeds[1]) for cells in worlds])
            first, *rest = zip(*answers, strict=True)
            again, changed = rest[:_SAME - 1], rest[_SAME - 1:]
            self.first, self.pages = [_pieces(r) for r in first], list(first)       # as the day went on: with what had been changed by then
            who = self.plan.tables[self.plan.identity]
            #: Whoever signed in has another password in these copies, since theirs is not in the log, unless the site keeps it as it is: (person, column) -> what stood there
            self.stand_ins = {(k, f"{who.name}.{c}"): str(v) for r, k in self.people.owner[who.name].items() if k in self._signs_in() for c, kind in who.kinds.items() if kind == "password" and k not in self._as_stored()
                              if (v := self._other(self.seed).get((who.name, c, r))) is not None}
            self.noise = [_drawn([a, *(_pieces(r) for r in more if r is not page)]) for a, page, *more in zip(self.first, first, *again, strict=True)]
            differs = [self._differs(w, first) for w in changed]
        self.unlike_the_log = [i for i, s in enumerate(self.sent) if s.status and first[i].status_code != s.status]
        self.seconds, self.people_there = time.monotonic() - began, len(units)
        unlike = set(self.unlike_the_log)
        out, count, met = {}, defaultdict(itertools.count), defaultdict(set)
        for i, s in enumerate(self.sent):
            v = out.setdefault(s.session, Verdict(s.session, 0, [self._called(k) for k in self.accounts.get(s.session, ())]))
            n = next(count[s.session])
            v.requests = n + 1
            v.unsure += "*" in self.noise[i]
            v.unlike += i in unlike
            if i not in self.wrote and not (i in self.logins and s.came_in) and not shows(self.first[i], texts, s.text()):
                v.in_vain.append(n)
            counts = [g for g in range(m) if not any(g in by.get(k, ()) for k in self.accounts.get(s.session, ()))]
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
        out.append(f"{'HOSTILE' if v.hostile else 'ok     '}  {v.session}{who}: " + (f"answers to requests {_short(v.of_others)} of {v.requests} depended on private data of others" if v.hostile
                                                                                   else f"{v.requests} requests, nothing of others")
                   + (f". NOT CERTAIN: {v.unlike} of them were answered differently than in the log" if v.unlike and not v.hostile else ""))
    return out
