"""
Whose data has left? (semester 8)

    python -m adf.protect breach --site site --log site/logs/proxy.jsonl                                # every session that was caught
    python -m adf.protect breach --site site --log proxy.jsonl --session 3f2a... --database backup.db   # one session, and the data as it was then

An attacker is stopped at some request, and what they had read before is gone. Whoever runs the site has to tell the people concerned, and needs to know who they are.
Searching the answers for known values does not find what left in another form: in hexadecimal, or one yes or no at a time. So the attacker's requests are made again on
copies of the application, and nobody looks for anything. One copy has the real data. In the others the private values of SOME people are different ones. Where an answer
changes, it had depended on somebody in that group. Every person is in half of the groups and no two in the same half, so the groups that change an answer spell out who
it was: 8 groups tell 70 people apart, 12 tell 924.

Then the opposite is tried, and that is the proof: everybody who is NOT named gets other values, several times. If a single answer changes, somebody is missing, and the search goes on.

It changes nothing in the real site and reads its database once. What it cannot know, it says: answers that came out differently from the log, data that is kept outside
the database, what was read from how long an answer took. It is no breach that an attacker saw what everybody may see, or what they had typed themselves.

Closest: Rail (Chen et al., OSDI 2014) makes the requests again on a repaired program, and needs the repair and an application written for it.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import itertools
import json
import math
import random
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from adf.addresses import same_page, without_dots
from adf.decoy import let_in, stored_password, twin
from adf.decoy.credential import honey_password
from adf.decoy.twin import _q
from adf.logstore import lines_of
from adf.protect.learn import _JWT, _LATE, Browser, Learnt, People, make_twin
from adf.protect.site import Copy, Site, free_ports

Cell = tuple[str, str, int]                 # table, column, rowid
_PASSWORD = "Quilt-7731!x"                  # where the log has only [REDACTED]
_HIDDEN = re.compile(r"\[REDACTED\]|%5BREDACTED%5D", re.I)
#: So many at most are tried one by one.
_ALONE = 10
#: Copies with the same data. What differs between them says nothing about anybody.
_SAME = 3
#: So many more are asked if an answer differs with other data. Homebox sorts its currencies by name, and two have the same: their order is drawn each time. Three copies said the same by chance,
#: the others did not, and practice called the page a hole (2026-12-31).
_MORE_OF_THE_SAME = 5
#: And so many copies apart from these are asked for such a page several times on end. Eight draws of one out of two are all the same once in 128 times: with a page opened twelve times that day, one
#: report in eleven would have named people for it (2026-12-31). Their other answers are not used, since whatever a page does it has done several times there.
_ASKED_ON_END = (2, 5)
_WORDS = re.compile(r"[^\w@.+/=-]+")
_NTH = re.compile(r"\[(\d+)\]")
#: Notes of the proxy on a request the application did not answer, or whose answer was not shown.
_WITH_DECOY = ("b3_static", "b4_full", "b5_fixed")
BY_LINK = "a link from another site"             # adf/proxy/proxy.py
_NOT_SHOWN = ("contained:", "replayed pre-divert view", "target response withheld", "upstream error")


# -- what the attacker sent -----------------------------------------------------

@dataclass
class Sent:
    session: str
    method: str
    path: str
    query: str = ""
    body: str = ""
    kind: str = ""
    cookies: dict[str, str] = field(default_factory=dict)
    signed: bool = False                    # was there an Authorization header?
    claims: str = ""                        # what the token in it said. The token itself is not in the log
    status: int = 0
    at: str = ""
    refused: bool = False                   # a login that did not work, whatever its status was
    seed: int = 0                           # of the proxy. `serve` draws a new one for everything it is going to invent, so it says who answered: see adf/protect/trace.py
    forged: str = ""                        # for adf/protect/retest.py: how the token is to be forged when this is asked again (adf/protect/forge.py)

    @property
    def came_in(self) -> bool:
        return self.status < 400 and not self.refused

    def text(self) -> str:
        """Everything they typed, as the application will have read it."""
        said = [self.path, urllib.parse.unquote_plus(self.query), self.body, urllib.parse.unquote_plus(self.body)]
        with contextlib.suppress(ValueError):
            said += [str(v) for _, v in twin._fields(self.body)] if self.body else []
        return "\n".join(said)


def _records(files: Iterable[Path]) -> list[dict]:
    return [json.loads(line) for f in files for line in lines_of(f)]


def _only_there(r: dict, before: bool) -> bool:
    """Was this answered by the decoy alone? `before`: had they been moved already when they asked?"""
    notes = r["run"].get("notes") or ""
    return any(n in notes for n in _NOT_SHOWN) or before and "served the target instead" not in notes


def caught(files: Iterable[Path]) -> dict[str, int]:
    """Session -> how many of its requests only the decoy has answered."""
    out, moved = Counter(), set()
    for r in _records(files):
        who = r["session"]["session_id"]
        out[who] += _only_there(r, who in moved) and r["run"].get("mode") in _WITH_DECOY
        if r["session"].get("in_decoy") and r["run"].get("mode") in _WITH_DECOY and BY_LINK not in (r["run"].get("notes") or ""):
            moved.add(who)
    return dict(+out)


def from_log(files: Iterable[Path], sessions: Iterable[str] = (), everybody: bool = False, moved_too: bool = False) -> list[Sent]:
    """The requests of these sessions that the application itself answered. Without `sessions`: of all that were caught, or of `everybody`.
    `moved_too`: and what they read in the decoy. It showed them the same rows, with invented data in them."""
    records = _records(files)
    wanted = set(sessions) or {r["session"]["session_id"] for r in records if everybody or r["session"].get("in_decoy") or r["decision"]["action"] == "divert"}
    out, moved = [], set()
    for r in records:
        who, ask, notes = r["session"]["session_id"], r["request"], r["run"].get("notes") or ""
        if who not in wanted:
            continue
        before = who in moved                       # the request that got them moved may still have been answered by the application
        if r["session"].get("in_decoy") and r["run"].get("mode") in _WITH_DECOY and BY_LINK not in notes:     # that one answer came from the decoy, and they were not moved
            moved.add(who)
        if _only_there(r, before) and not (moved_too and "upstream error" not in notes and (ask["method"] in ("GET", "HEAD") or "signed in" in notes)):
            continue
        cookies = dict(c.strip().partition("=")[::2] for c in ask["headers"].get("cookie", "").split(";") if "=" in c)
        out.append(Sent(who, ask["method"], without_dots(ask["path"]), ask.get("query") or "", ask.get("body") or "", ask.get("content_type") or "", cookies,
                        "authorization" in (ask.get("header_order") or ()), ask["headers"].get("authorization", ""), r["response"]["status"], r.get("ts") or "", "not signed in" in notes, r["run"].get("seed") or 0))
    return out


# -- comparing answers -------------------------------------------------------------

def _opened(text: str) -> str:
    """A signed token carries readable text about somebody. Its time and its signature say nothing."""
    def read(m: re.Match) -> str:
        with contextlib.suppress(ValueError):
            part = m[0].split(".")[1]
            return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "replace")
        return m[0]
    return _LATE.sub("T", _JWT.sub(read, text))


def _pieces(r: httpx.Response) -> tuple[int, dict[str, list[str]]]:
    """An answer taken apart, so that two of them can be compared place by place."""
    kind, out = r.headers.get("content-type", "").lower(), {}
    if "json" in kind:
        with contextlib.suppress(ValueError):
            todo = [("", r.json())]
            while todo:
                at, x = todo.pop()
                if isinstance(x, dict):
                    todo += [(f"{at}.{k}", v) for k, v in x.items()] or [(at + "{}", "")]
                elif isinstance(x, list):
                    todo += [(f"{at}[{i}]", v) for i, v in enumerate(x)] or [(at + "[]", "")]
                else:
                    out[at] = _WORDS.split(_opened(str(x)))
            return r.status_code, out
    if not kind.startswith("text/") and not any(w in kind for w in ("json", "xml", "javascript", "form")) and r.content:
        return r.status_code, {"file": [hashlib.sha256(r.content).hexdigest()]}
    text = re.sub(r"/tmp/adf-copy-\w+", "D", _opened(r.text))
    return r.status_code, {str(i): _WORDS.split(line) for i, line in enumerate(re.split(r"[<>\n]+", text))}


def _drawn(answers: list[tuple[int, dict]]) -> set[str]:
    """Fields that differ although everybody has the same data: each copy draws them for itself, a number or a time. In every entry of a list, not only where it was seen."""
    return {"*" if at == "*" else _NTH.sub("[]", at) for b in answers[1:] for at, *_ in _where(answers[0], b)}


def _where(a: tuple[int, dict], b: tuple[int, dict]) -> set[tuple]:
    """The places at which two answers differ. ("*",) is the whole of it: another status, or more or fewer parts."""
    if a[0] != b[0] or a[1].keys() != b[1].keys():
        return {("*",)}
    return {(at, k) for at, one in a[1].items() for k in (range(len(one)) if len(one) == len(b[1][at]) else ["*"]) if k == "*" or one[k] != b[1][at][k]}


def _lists(there: dict[str, list[str]]) -> dict[str, dict[int, dict[str, list[str]]]]:
    """Every list in an answer: where it stands -> number of the entry -> what is in it."""
    out: dict = defaultdict(lambda: defaultdict(dict))
    for at, words in there.items():
        for m in _NTH.finditer(at):
            out[at[:m.start()]][int(m[1])][at[m.end():]] = words
    return out


def _shuffled(answers: list[tuple[int, dict]]) -> set[str]:
    """Lists that hold the same in every copy, each time in another order: a program that goes through a map does so (the currencies of Homebox). Such a list is compared by what is in it. Elsewhere
    the order counts, since an injection can make it tell something."""
    whole = [{at: [sorted(x[i].items()) for i in sorted(x)] for at, x in _lists(there).items()} for _, there in answers]
    return {_NTH.sub("[]", at) for b in whole[1:] for at, x in whole[0].items() if at in b and x != b[at] and sorted(x) == sorted(b[at])}


def _steady(answers: list[httpx.Response]) -> tuple[tuple[int, dict], set[str], set[str]]:
    """What copies with the same data answered to one request: the first of them, where the others differ from it, and the lists that come in any order."""
    same = [_pieces(answers[0]), *(_pieces(r) for r in answers[1:] if r is not answers[0])]
    loose = _shuffled(same)
    same = [_in_order(a, loose) for a in same]
    return same[0], _drawn(same), loose


def _in_order(answer: tuple[int, dict], loose: set[str]) -> tuple[int, dict]:
    if not loose:
        return answer
    place = {at: {i: n for n, i in enumerate(sorted(x, key=lambda i: sorted(x[i].items())))} for at, x in _lists(answer[1]).items() if _NTH.sub("[]", at) in loose}
    return answer[0], {_NTH.sub(lambda m, at=at: f"[{place[at[:m.start()]][int(m[1])]}]" if at[:m.start()] in place else m[0], at): words for at, words in answer[1].items()}


def _used_up(first: httpx.Response, later: list[list[httpx.Response]]) -> bool:
    """Asked again, copies with the same data say the same as each other, and all of it is something else than the first time: a link that works once. That is no chance, so it is not to be taken
    for one, and the first answer stands. `later`: for each time they were asked again, what each copy said."""
    there = _pieces(first)
    return all(("*",) in _where(there, (one := [_pieces(r) for r in more])[0]) and "*" not in _drawn(one) for more in later)


def _telling(values: Iterable[object]) -> set[str]:
    """Words long enough not to turn up by chance."""
    return {w for v in values if v is not None for w in _WORDS.split(str(v)) if len(w) > 4 and not (w.isdigit() and len(w) < 9)}


def _shows(r: httpx.Response, places: set[tuple], loose: set[str], invented: set[str]) -> bool:
    """Does something stand in each of these fields, or beside it in the same entry, that was made up for this copy and is nowhere else? Then no chance has put it there. The size of a file is told
    beside its name. Elsewhere in the answer does not do: a list in any order may stand next to somebody's data."""
    proven = {x for at, words in _in_order(_pieces(r), loose)[1].items() if not invented.isdisjoint(words) for x in (at, at.rpartition(".")[0] or at)}
    return all(len(p) == 2 and not proven.isdisjoint((p[0], p[0].rpartition(".")[0] or p[0])) for p in places)


def _otherwise(first: tuple[int, dict], r: httpx.Response, noise: set[str], loose: set[str]) -> set[tuple]:
    """Where this answer differs from the first one, beyond what differs by itself."""
    return set() if "*" in noise else {p for p in _where(first, _in_order(_pieces(r), loose)) if _NTH.sub("[]", p[0]) not in noise}


# -- telling many people apart with few copies -----------------------------------------

def codes(units: list, rng: random.Random) -> tuple[int, dict]:
    """(number of groups, unit -> the groups it is in): half of them, and never the same half twice."""
    m = 2
    while math.comb(m, m // 2) < len(units):
        m += 2
    halves = list(itertools.islice(itertools.combinations(range(m), m // 2), 200_000))
    rng.shuffle(halves)
    return m, {u: frozenset(h) for u, h in zip(units, halves, strict=False)}


def decode(answers: list[set[tuple]], by: dict) -> tuple[set, list[set]]:
    """`answers[g]`: where one answer changed with group g. Returns (who it was for certain, for each place that depends on several: who may be among them)."""
    sure, several = set(), []
    known = [g for g, x in enumerate(answers) if ("*",) not in x]
    broken = {at for x in answers for at, *k in x if k == ["*"]}                    # a text with more words than before: it counts as one
    places = {(at, "*") if at in broken else (at, *k) for x in answers for at, *k in x if at != "*"}
    for place in [*places, ("*",)]:
        there = known if place != ("*",) else range(len(answers))
        hit = {g for g in there if any(p == place or place[-1] == "*" and p[0] == place[0] for p in answers[g])}
        if not hit:
            continue
        exact = [u for u, code in by.items() if {g for g in code if g in there} == hit] if len(there) > len(answers) // 2 else []
        if len(exact) == 1:
            sure.add(exact[0])
        elif may := {u for u, code in by.items() if {g for g in code if g in there} <= hit}:
            several.append(may)
    return sure, several


# -- the report ----------------------------------------------------------------------------

@dataclass
class Person:
    key: object
    called: str
    plain: dict[str, list[int]] = field(default_factory=dict)       # "table.column" -> the requests whose answer had it, readable
    hidden: list[int] = field(default_factory=list)                 # requests whose answer depended on them without showing it
    hidden_in: dict[str, list[int]] = field(default_factory=dict)   # ... and on which columns, in which of them
    certain: bool = True


@dataclass
class Breach:
    requests: int = 0
    unlike_the_log: list[int] = field(default_factory=list)         # answered with another status than then
    people: list[Person] = field(default_factory=list)
    everybody: int = 0
    complete: bool = False                                          # other values for everybody not named changed nothing
    tried: int = 0                                                  # how often that was tried
    own: list[str] = field(default_factory=list)
    posed_as: list[str] = field(default_factory=list)               # their requests carried a token of these people, and the log has no sign-in for it
    guessed: list[str] = field(default_factory=list)
    outside: dict[object, list[str]] = field(default_factory=dict)  # person -> what of theirs stood in an answer and does not come from the database
    unsteady: list[int] = field(default_factory=list)               # two copies with the same data answered differently
    copies: int = 0
    seconds: float = 0.0
    more: dict[str, list[int]] = field(default_factory=dict)        # columns something else had left of, and nobody can say of which of these people
    said: list[str] = field(default_factory=list)                   # the requests, for a person to read
    called: dict = field(default_factory=dict)

    def lines(self) -> list[str]:
        out = [f"{self.requests} requests were answered by the application. They were made again on {self.copies} copies in {self.seconds:.0f} seconds."]
        if self.unlike_the_log:
            out.append(f"NOT REPEATED: {len(self.unlike_the_log)} answers had another status than in the log, so for these nothing is certain: requests {_short(self.unlike_the_log)}.")
        out.append(f"\nData of {len({p.key for p in self.people} | self.outside.keys())} of {self.everybody} people had left:" if self.people or self.outside else
                   f"\nNobody's private data had left ({self.everybody} people).")
        for p in self.people:
            what = [f"{place} (request {_short(at)})" for place, at in sorted(p.plain.items())]
            if p.hidden:
                what += [f"{column} (request {_short(at)}; not readable there, but the answer depended on it)" for column, at in sorted(p.hidden_in.items())] or [
                    f"something (request {_short(p.hidden)}; not readable there, but the answer depended on it)"]
            out.append(f"  {p.called}{'' if p.certain else ' (possibly)'}: {'; '.join(what) or 'an answer depended on them'}")
        out += [f"  {self.called.get(who, who)}: {', '.join(what)}, from outside the database" for who, what in sorted(self.outside.items(), key=str)]
        out += [f"  And {column} (request {_short(sorted(set(at)))}) of some of them. It cannot be said of whom: treat all of them as concerned." for column, at in sorted(self.more.items())]
        out.append(f"\nCHECKED: everybody else was given other data {self.tried} times, and not one answer changed." if self.complete else
                   "\nNOT COMPLETE: answers still depended on people who are not named. Treat everybody as concerned.")
        if self.unsteady:
            out.append(f"{len(self.unsteady)} answers differ by themselves from copy to copy. Only what is the same in them was compared.")
        if self.own:
            out.append(f"They signed in as {', '.join(self.own)} with the right password. If that was not their own account, everything of that person counts as well (--not-theirs).")
        if self.posed_as:
            out.append(f"They acted as {', '.join(self.posed_as)} without that password being typed in this log: the sign-in was tricked, the token forged or stolen, or the log begins too late.")
        if self.guessed:
            out.append(f"They typed the names of {len(self.guessed)} people who exist, and may have learnt that they do: {', '.join(self.guessed[:8])}{' ...' if len(self.guessed) > 8 else ''}.")
        return [*out, "Not looked at: data the application keeps outside its database, and what can be read from how long an answer takes."]


def _short(numbers: list[int]) -> str:
    out = []
    for _, run in itertools.groupby(enumerate(sorted(numbers)), lambda x: x[1] - x[0]):
        run = [n + 1 for _, n in run]
        out.append(str(run[0]) if len(run) == 1 else f"{run[0]}-{run[-1]}")
    return ", ".join(out[:12]) + (" ..." if len(out) > 12 else "")


def _written(secret: str, hidden: str, kind: str) -> str:
    """As it has to stand in the body: real passwords have quotes and ampersands in them."""
    if hidden.startswith("%") or "urlencoded" in kind:
        return urllib.parse.quote(secret, safe="")
    return json.dumps(secret, ensure_ascii=False)[1:-1] if "json" in kind else secret


class Investigation:
    def __init__(self, site: Site, learnt: Learnt, sent: list[Sent], *, seed: int, times: int = 4, at_once: int = 8, not_theirs: Iterable[str] = (), theirs: Iterable[str] = (), session_cookie: str = "adf_sid") -> None:
        self.site, self.learnt, self.sent, self.seed, self.times, self.at_once = site, learnt, sent, seed, times, at_once
        self.not_theirs, self.theirs, self.session_cookie, self.copies = set(not_theirs), set(theirs), session_cookie, 0

    def run(self) -> Breach:
        began = time.monotonic()
        report = Breach(requests=len(self.sent), said=[f"{s.method} {s.path}{'?' + s.query if s.query else ''}"[:200] for s in self.sent])
        with tempfile.TemporaryDirectory(prefix="adf-breach-") as d:
            self.folder = Path(d)
            self._read()
            report.own, report.guessed, report.everybody = [self._called(k) for k in self.own], [self._called(k) for k in self.guessed], len(self.units)
            report.posed_as = [self._called(k) for k in self.posed_as]
            if self.sent:
                self._investigate(report)
            else:                                   # nothing was answered, so nothing has left
                report.complete = True
            report.called = {k: self._all_of(k) for k in report.outside}
        report.copies, report.seconds = self.copies, time.monotonic() - began
        return report

    # -- who is in the database, and what of it is private ---------------------------------

    def _read(self) -> None:
        self.source = self.folder / "source.sqlite"
        self.site.snapshot(self.source)
        self.seeds = [self.seed + 7919 * i for i in range(self.times)]
        self.twins: dict[int, dict[Cell, object]] = {}
        self._plain: dict | None = None
        overrides = self.learnt.kinds()
        for s in self.seeds:
            self.plan, overrides = make_twin(self.source, self.folder / f"t{s}", s, overrides)
        self.people = People(self.source, self.plan, self.seed)
        login, who = self.learnt.login, self.plan.tables[self.plan.identity]
        with contextlib.closing(sqlite3.connect(self.source)) as conn:
            #: person -> who stands for everybody of their household. What a family owns is nobody's secret from one of them
            self.stands_for = twin.households(conn, self.plan)
            self.names = {key: [str(v) for v in values if v not in (None, "")] for key, *values in
                          conn.execute(f"SELECT {', '.join(map(_q, [who.key, *(c for c, k in who.kinds.items() if k in ('username', 'email'))]))} FROM {_q(who.name)}")}
            by_name = {n.lower(): k for k, names in self.names.items() for n in names}
            self.logins = {i: by_name.get(self._name_in(s).lower()) for i, s in enumerate(self.sent) if s.method == "POST" and login and same_page(s.path, login["path"])}
            entered = self._who_is_who(by_name)
            typed = self._typed()
            words = set(re.split(r"[\s&=,;:\"'{}\[\]()<>]+", typed.lower()))
            self.guessed = {k for k, names in self.names.items() if k not in entered and any(n.lower() in words for n in names)}
            open_, public = self._for_everybody(conn), self._public_text(conn)
            for rule in let_in.rules(self.learnt.finish().get("ADF_DECOY__MEMBER_ROWS", ""), self.plan) if self.own else ():
                for k in self.own:
                    open_ |= {(t, c, r) for (t, c), rows in let_in.rows(conn, self.plan, [rule], k).items() for r in rows}
            values = {(t.name, c, row[0]): v for t in self.plan.tables.values() if t.personal and (cs := [c for c, k in t.kinds.items() if k != "keep"])
                      for row in conn.execute(f"SELECT rowid, {', '.join(map(_q, cs))} FROM {_q(t.name)}") for c, v in zip(cs, row[1:], strict=True) if v not in (None, "")}
        one = {str(v)[:4]: str(v) for (t, c, _), v in values.items() if self.plan.tables[t].kinds[c] == "password"}
        if package := next(filter(None, map(stored_password.needs_a_package, one.values())), ""):
            raise RuntimeError(f"the passwords of this site are stored with {package}: pip install {package}. Without it nobody could sign in on the copies, and the names would be wrong")
        known = {str(values[cell]) for cell in open_ if cell in values}             # shown to everybody in one place: no secret in another
        secret = lambda v: isinstance(v, bytes) or str(v) not in known and not (len(str(v)) >= 5 and (str(v) in typed or str(v) in public))
        self.units: dict[object, set[Cell]] = defaultdict(set)
        for cell, v in values.items():
            person = self._unit(self.people.owner.get(cell[0], {}).get(cell[2]))
            if person not in map(self._unit, self.own) and secret(v):
                self.units[person if person is not None else f"rows of {cell[0]} that belong to nobody"].add(cell)
        self.unit_of = {cell: u for u, cells in self.units.items() for cell in cells}
        self.values = values

    def _unit(self, person: object) -> object:
        return self.stands_for.get(person, person)

    def _typed(self) -> str:
        return "\n".join(s.text() for s in self.sent)

    def _who_is_who(self, by_name: dict) -> list:
        """Whose data is their own, and as whom they acted. Returns the accounts whose password was typed."""
        entered = list(dict.fromkeys(k for i, k in self.logins.items() if k is not None and self.sent[i].came_in))
        # whoever comes in with a second name may have got that one here: only the first is taken for their own, unless somebody knows better
        says = lambda k, names: bool(names & {str(k), *self.names[k]})
        self.own = {k for n, k in enumerate(entered) if not says(k, self.not_theirs) and (n == 0 or says(k, self.theirs))}
        self.borrowed, self.posed_as, tricked = {}, [], set()
        for i, s in enumerate(self.sent):
            if s.came_in and i in self.logins and self.logins[i] is None:
                tricked.add(s.session)              # the same words will open the copies too
            if s.claims and (k := self._claimed(s, by_name)) is not None and k not in entered:
                self.posed_as += [k] if k not in self.posed_as else []
                if s.session not in tricked:
                    self.borrowed[i] = k
        return entered

    @staticmethod
    def _claimed(s: Sent, by_name: dict) -> object:
        return next((by_name[str(v).lower()] for _, v in twin._fields(s.claims) if str(v).lower() in by_name), None)

    def _name_in(self, s: Sent) -> str:
        return next((str(v) for n, v in twin._fields(s.body) if n == self.learnt.login["name"]), "") if s.body else ""

    def _called(self, key) -> str:
        return " / ".join(self.names.get(key) or [str(key)])

    def _all_of(self, unit) -> str:
        """Everybody of a household: what was read is no less the second one's than the first one's."""
        return " and ".join([self._called(unit), *(self._called(k) for k, first in self.stands_for.items() if first == unit and k != unit)])

    def _public_text(self, conn: sqlite3.Connection) -> str:
        """What stands in the tables of nobody: a name in the description of an article is no secret."""
        return twin.public_text(conn, self.plan)

    def _for_everybody(self, conn: sqlite3.Connection) -> set[Cell]:
        """What the settings declare as shown to everybody, or to everybody with an account."""
        out: set[Cell] = set()
        for rule in filter(None, self.learnt.finish()["ADF_DECOY__SHARED_ROWS"].split(", ")):
            table, flag, value, column = re.match(r"(\w+)(?:\[(\w+)=([^\]]*)\])?(?:\.(\w+))?", rule).groups()
            if table in self.plan.tables:
                rows = [r for (r,) in conn.execute(f"SELECT rowid FROM {_q(table)}" + (f" WHERE CAST({_q(flag)} AS TEXT) = ?" if flag else ""), (value,) if flag else ())]
                out |= {(table, c, r) for c in ([column] if column else self.plan.tables[table].kinds) for r in rows}
        return out

    def no_news(self, i: int, whose: object, column: str, value: str) -> bool:
        """Is it known that this could be read in this answer as something else than a leak? adf/protect/trace.py knows it."""
        return False

    # -- copies in which some people have other data ------------------------------------------

    def _other(self, seed: int) -> dict[Cell, object]:
        if seed not in self.twins:
            rng, out = random.Random(seed), {}
            column: dict[tuple, dict[str, object]] = defaultdict(dict)
            for (t, c, _), v in self.values.items():
                column[t, c][repr(v)] = v
            with contextlib.closing(sqlite3.connect(self.folder / f"t{seed}" / "twin.sqlite")) as conn:
                for t in self.plan.tables.values():
                    cs = [c for c, k in t.kinds.items() if k != "keep"] if t.personal else []
                    for r, *row in conn.execute(f"SELECT rowid, {', '.join(map(_q, cs))} FROM {_q(t.name)}") if cs else ():
                        out |= {(t.name, c, r): v for c, v in zip(cs, row, strict=True)}
            for cell, v in self.values.items():             # what several people have in common was left as it was: here it is changed too
                if out.get(cell) == v:
                    if others := sorted(column[cell[:2]].keys() - {repr(v)}):
                        out[cell] = column[cell[:2]][rng.choice(others)]
                    elif isinstance(v, (int, float)):
                        out[cell] = v + 1
            self.twins[seed] = out
        return self.twins[seed]

    def _database(self, cells: Iterable[Cell], seed: int, out: Path) -> None:
        other = self._other(seed)
        kinds = self.plan.tables[self.plan.identity].kinds
        passwords = [(self.plan.identity, c, r) for r, k in self.people.owner[self.plan.identity].items() if k in self._signs_in()
                     for c, kind in kinds.items() if kind == "password"]
        shutil.copyfile(self.source, out)
        with contextlib.closing(sqlite3.connect(out)) as conn:
            for (t, c, r), v in [*((cell, other[cell]) for cell in cells if cell not in passwords), *((cell, v) for cell in passwords if (v := self._password_cell(cell, cells, seed)) is not None)]:
                with contextlib.suppress(sqlite3.IntegrityError):
                    conn.execute(f"UPDATE {_q(t)} SET {_q(c)} = ? WHERE rowid = ?", (v, r))
            conn.commit()

    def _has_another(self, key: object, cells: set) -> bool:
        """Is the password of this account, whose owner signs in, one of those that are different in this copy?"""
        return False

    def _password_cell(self, cell: Cell, cells: set, seed: int) -> object:
        """What is stored for somebody who signs in. None: what is there already."""
        key = self.people.owner[cell[0]][cell[2]]
        return self._other(seed)[cell] if self._has_another(key, cells) else None if key in self._as_stored() else self._other(self.seed)[cell]

    def _password_of(self, key: object, cells: set, seed: int) -> str:
        """What opens this account in a copy where `cells` are different."""
        return honey_password(seed, key) if self._has_another(key, cells) else self._as_stored().get(key) or honey_password(self.seed, key)

    def _as_stored(self) -> dict:
        """Passwords the site keeps as they are: nobody needs another one to sign in on a copy. Everybody had got one, and with two invented words that begin alike the judge missed whoever had read
        a password letter by letter: what they had asked was about the real one (2026-12-30)."""
        if self._plain is None:
            who, other = self.plan.tables[self.plan.identity], self._other(self.seed)
            self._plain = {k: v for r, k in self.people.owner[who.name].items() for c, kind in who.kinds.items()
                           if kind == "password" and isinstance(v := self.values.get((who.name, c, r)), str) and other.get((who.name, c, r)) == honey_password(self.seed, k)}
        return self._plain

    def _words_in(self, s: Sent, cells: set, seed: int) -> tuple[str, str, str]:
        """Address, query and body, as they are to be sent to such a copy."""
        return s.path, s.query, s.body

    def _signs_in(self) -> set:
        """Accounts whose password was typed. It is not in the log, so in the copies they have one that is known."""
        return {k for i, k in self.logins.items() if k is not None and self.sent[i].came_in} | set(self.borrowed.values())

    def _worlds(self, wanted: list[tuple[set, int]], on_end: Collection[int] = ()) -> list[list]:
        """All requests, made again on one copy for each (cells that are different, seed). With `on_end` every answer is a list, and these requests are made several times."""
        self.copies += len(wanted)
        ports = free_ports(len(wanted))

        def one(k: int) -> list[httpx.Response]:
            cells, seed = wanted[k]
            with tempfile.TemporaryDirectory(dir=self.folder) as d:
                self._database(cells, seed, Path(d) / "world.sqlite")
                copy = Copy(self.site, Path(d) / "world.sqlite", self.plan, ports[k])
                try:
                    out = self._on_end(copy.url, cells, seed, on_end) if on_end else self._again(copy.url, cells, seed)
                    if k == 0 and not cells and not on_end:
                        with copy.look() as after:
                            self.made = self._new_in(after)
                    return out
                finally:
                    copy.stop()
        for s in {seed for _, seed in wanted} | {self.seed}:
            self._other(s)
        with ThreadPoolExecutor(self.at_once) as pool:
            return list(pool.map(one, range(len(wanted))))

    def _new_in(self, after: sqlite3.Connection) -> set[str]:
        """What the session itself has put there: whoever joins with a common password has the same digest as others, and it is still their own."""
        out: set[str] = set()
        with contextlib.closing(sqlite3.connect(self.source)) as before:
            for t in self.plan.tables.values():
                if t.personal:
                    there = {r for (r,) in before.execute(f"SELECT rowid FROM {_q(t.name)}")}
                    out |= {twin._in_json(str(v)) for r, *row in after.execute(f"SELECT rowid, * FROM {_q(t.name)}") if r not in there for v in row if v not in (None, "")}
        return out

    def _again(self, url: str, cells: set, seed: int) -> list[httpx.Response]:
        return list(self._one_by_one(url, cells, seed))

    def _on_end(self, url: str, cells: set, seed: int, which: Collection[int]) -> list[list[httpx.Response]]:
        run, out = self._one_by_one(url, cells, seed), []
        for i, r in enumerate(run):
            out.append([r, *(run.send(True) for _ in range(_ASKED_ON_END[1] - 1 if i in which else 0))])
        return out

    def _drawn_on_end(self, first: list[httpx.Response], which: Collection[int]) -> dict[int, list[httpx.Response]]:
        """What copies with the same data say if they are asked for these pages several times on end."""
        copies, out = self._worlds([(set(), self.seed)] * _ASKED_ON_END[0], which) if which else [], {}
        for i in which:
            times = list(zip(*(c[i] for c in copies), strict=True))
            if not _used_up(first[i], times[1:]) and all(r.status_code != 429 for one in times for r in one):
                out[i] = [r for one in times for r in one]
        return out

    def _one_by_one(self, url: str, cells: set, seed: int) -> Iterator[httpx.Response]:
        browsers: dict[str, Browser] = {}
        tokens, account, changed = {}, {}, set()
        login = self.learnt.login
        for i, s in enumerate(self.sent):
            if s.session not in browsers:
                browsers[s.session] = Browser(url)
            b = browsers[s.session]
            secrets = [_PASSWORD]
            if i in self.logins and (key := self.logins[i]) is not None:            # somebody may have changed it a moment ago, or somebody else's
                theirs_now = [self._password_of(key, cells, seed), _PASSWORD]
                secrets = (theirs_now[::-1] if key in changed else theirs_now) if s.came_in else ["wrong-7731"]
            if i in self.borrowed and (s.session, self.borrowed[i]) not in tokens:
                tokens[s.session, self.borrowed[i]] = self._token_of(url, self.borrowed[i], cells, seed, s)
            token, jar = tokens.get((s.session, self.borrowed[i]) if i in self.borrowed else s.session, ""), dict(b.cookies)
            theirs = {k: token if token and _JWT.fullmatch(v) else v for k, v in s.cookies.items() if k not in jar and k != self.session_cookie}
            b.cookies, b.token = theirs | jar, token if s.signed else ""
            where, query, body = self._words_in(s, cells, seed)
            path = urllib.parse.quote(where, safe="%/:@!$&'()*+,;=~-._[]|^{}`\\\"<>") + ("?" + query if query else "")
            for secret in secrets:
                put = lambda m, secret=secret: _written(secret, m[0], s.kind)

                def ask(b=b, s=s, path=path, body=body, put=put) -> httpx.Response:
                    try:
                        return b(s.method, path, content=_HIDDEN.sub(put, body).encode() if body else None, headers={"Content-Type": s.kind} if s.kind else {})
                    except httpx.HTTPError as e:
                        return httpx.Response(599, text=type(e).__name__)
                r = ask()
                if worked := r.status_code < 400 and (i not in self.logins or login["gives"] not in ("jwt", "field") or bool(self._token_in(r))):
                    break
            for name in theirs.keys() & b.cookies.keys():
                if b.cookies[name] == theirs[name]:
                    del b.cookies[name]
            if worked and i in self.logins:
                account[s.session] = self.logins[i]
                tokens[s.session] = self._token_in(r) or token
            elif r.status_code < 400 and s.method != "GET" and _HIDDEN.search(s.body) and account.get(s.session) is not None:
                changed.add(account[s.session])
            once_more = yield r
            while once_more:                    # the very same, and afterwards this visitor has what they had after the first time
                after = b.cookies, b.token
                b.cookies, b.token = theirs | jar, token if s.signed else ""
                r = ask()
                b.cookies, b.token = after
                once_more = yield r
        for b in browsers.values():
            b.close()

    def _token_in(self, r: httpx.Response) -> str:
        login = self.learnt.login
        if login["gives"] == "jwt":
            return (_JWT.search(r.text) or [""])[0]
        return next((str(v) for n, v in twin._fields(r.text) if n == login["called"]), "") if login["gives"] == "field" else ""

    def _token_of(self, url: str, key: object, cells: set, seed: int, s: Sent) -> str:
        """A real one, for requests that came with a forged or stolen one."""
        login, b = self.learnt.login, Browser(url)
        try:
            row = next(r for r, k in self.people.owner[self.plan.identity].items() if k == key)
            cell = self.plan.identity, login["column"], row
            name = self._other(seed)[cell] if cell in cells else self.values.get(cell, "")
            return self._token_in(b("POST", login["path"], **{login["as"]: {login["name"]: name, login["password"]: self._password_of(key, cells, seed)}}))
        finally:
            b.close()

    # -- who it was ---------------------------------------------------------------------------

    def _investigate(self, report: Breach) -> None:
        everybody = set(self.unit_of)
        first, *again = (answers := self._worlds([(set(), self.seed)] * _SAME + [(everybody, s) for s in self.seeds]))[:_SAME]
        changed = answers[_SAME:]
        report.unlike_the_log = [i for i, s in enumerate(self.sent) if s.status and first[i].status_code != s.status]
        self._compare(first, again)
        if any(any(self._differs(w)) for w in changed):
            self._compare(first, again := [*again, *self._worlds([(set(), self.seed)] * _MORE_OF_THE_SAME)])
            if held := {i for w in changed for i, x in enumerate(self._differs(w)) if x and self.sent[i].method == "GET"}:
                self._compare(first, again, self._drawn_on_end(first, held))
        report.unsteady = [i for i, n in enumerate(self.noise) if n]
        differs = {s: self._differs(w) for s, w in zip(self.seeds, changed, strict=True)}
        found = self._readable(first, changed, report)
        sure, possible = set(found), set()
        self.depends: dict[object, set[int]] = defaultdict(set)         # person -> requests whose answer changed with them
        for turn in range(6):
            named = sure | possible
            rest = {cell for cell in everybody if self.unit_of[cell] not in named}
            if named:                       # the proof, or what is still to be explained
                left = {s: self._differs(w) for s, w in zip(self.seeds, self._worlds([(rest, s) for s in self.seeds]), strict=True)} if rest else {}
            else:
                left = differs
            report.tried = len(self.seeds)
            if not any(any(x) for x in left.values()):
                report.complete = True
                break
            if turn == 5:
                break
            seed = max(left, key=lambda s: sum(map(bool, left[s])))
            units = sorted({self.unit_of[c] for c in rest}, key=str)
            m, by = codes(units, random.Random(seed + turn))
            worlds = [self._differs(w) for w in self._worlds([({c for c in rest if g in by[self.unit_of[c]]}, seed) for g in range(m)])]
            new, several = set(), []
            for i in range(len(self.sent)):
                one, more = decode([w[i] for w in worlds], by)
                new |= one
                for u in one:
                    self.depends[u].add(i)
                several += more
            if not new and several:         # an answer that says something about several at once: each of those who may be meant is tried alone
                may = min(several, key=len)
                new = {u for u, at in self._alone({u: self.units[u] & rest for u in may}, seed).items() if at} if len(may) <= _ALONE else set()
                possible |= may - new if not new else set()
            sure |= new
            if not new and not several:
                possible |= set(units)
        self._describe(report, found, sure, possible, differs)

    def _alone(self, cells: dict[object, set[Cell]], seed: int) -> dict[object, set[int]]:
        """Which answers change if only this one is different."""
        worlds = self._worlds([(c, seed) for c in cells.values()])
        return {u: {i for i, x in enumerate(self._differs(w)) if x} for u, w in zip(cells, worlds, strict=True)}

    def _compare(self, first: Iterable[httpx.Response], again: Iterable[Iterable[httpx.Response]], later: dict[int, list[httpx.Response]] | None = None) -> None:
        """What copies with the same data answered: the first of them, and in which places the others differ from it. `later`: request -> what they said when they were asked again."""
        self.first, self.noise, self.loose = [], [], []
        for i, pages in enumerate(zip(first, *again, strict=True)):
            there, noise, loose = _steady([*pages, *(later or {}).get(i, ())])
            self.first.append(there), self.noise.append(noise), self.loose.append(loose)

    def _differs(self, answers: list[httpx.Response], pages: Iterable[httpx.Response] = ()) -> list[set[tuple]]:
        """`pages`: those of the first copy. Whoever holds one answer for both has compared them already."""
        out = []
        for a, r, noise, loose, page in zip(self.first, answers, self.noise, self.loose, pages or [None] * len(answers), strict=True):
            out.append(set() if r is page else _otherwise(a, r, noise, loose))
        return out

    def _readable(self, first, changed, report: Breach) -> dict[object, dict[str, list[int]]]:
        """Private values that stand in an answer as they are, and are gone when their owner has another one. A value that several people have
        (an address of the network, a family's phone) does not say whose it was: who that is comes out when each of them is changed."""
        found: dict = defaultdict(lambda: defaultdict(list))
        self.shared: dict = defaultdict(lambda: defaultdict(list))
        typed = "\n".join(s.text() for s in self.sent)
        for i, r in enumerate(first):
            said = lambda x: set(self.people.pattern.findall(twin.words_of(x))) if self.people.of_value and x.status_code < 400 else set()
            gone = said(r) - set.intersection(*(said(w[i]) for w in changed))
            for v in said(r):
                several = len({self.people.owner.get(t, {}).get(row) for t, _, row in self.people.of_value[v]}) > 1
                for cell in self.people.of_value[v]:
                    if (unit := self.unit_of.get(cell)) is None or self.no_news(i, unit, f"{cell[0]}.{cell[1]}", v):
                        continue
                    if several:
                        self.shared[unit][f"{cell[0]}.{cell[1]}"].append(i)
                    elif v in gone:
                        found[unit][f"{cell[0]}.{cell[1]}"].append(i)
                    elif v not in typed and v not in self.made and self.plan.tables[cell[0]].kinds[cell[1]] not in ("text", "path", "number", "mixed"):
                        if (place := f"{cell[0]}.{cell[1]}") not in report.outside.setdefault(unit, []):
                            report.outside[unit].append(place)
            if (cell := self.people.files.get(r.content)) and cell in self.unit_of and r.status_code < 400:
                found[self.unit_of[cell]][f"{cell[0]}.{cell[1]}"].append(i)
        return found

    def _describe(self, report: Breach, found: dict, sure: set, possible: set, differs: dict) -> None:
        """What had left of whom. For those nobody can read it of, the same again with columns instead of people."""
        for u in sure:                  # beside what is only theirs, or in an answer that changes with them
            theirs = self.depends[u] | {i for at in found.get(u, {}).values() for i in at}
            for place, at in self.shared.get(u, {}).items():
                if seen := theirs & set(at):
                    found[u][place] += seen
        people = {u: Person(u, self._all_of(u), {p: sorted(set(at)) for p, at in found.get(u, {}).items()}, certain=u in sure) for u in sorted(sure | possible, key=str)}
        if hidden := [p for p in people.values() if not p.plain]:
            cells = {c for p in hidden for c in self.units[p.key]}
            columns = sorted({f"{t}.{c}" for t, c, _ in cells})
            seed = max(differs, key=lambda s: sum(map(bool, differs[s])))
            m, by = codes(columns, random.Random(seed))
            worlds = [self._differs(w) for w in self._worlds([({(t, c, r) for t, c, r in cells if g in by[f"{t}.{c}"]}, seed) for g in range(m)])]
            which, unsure = defaultdict(set), set()     # column -> the requests whose answer depended on it
            for i in range(len(self.sent)):
                one, more = decode([w[i] for w in worlds], by)
                for c in one:
                    which[c].add(i)
                unsure |= set().union(*more)
            if 0 < len(unsure - which.keys()) <= _ALONE:       # one field made of two columns
                which |= {u: at for u, at in self._alone({u: {(t, c, r) for t, c, r in cells if f"{t}.{c}" == u} for u in sorted(unsure - which.keys())}, seed).items() if at}
            at = [i for i in range(len(self.sent)) if any(w[i] for w in worlds)]
            for p in hidden:                            # what one request gave away of one person, another did not of the others
                p.hidden = sorted(self.depends[p.key]) or at
                p.hidden_in = {c: at for c in sorted(which) if (at := sorted(which[c] & set(p.hidden))) and any(f"{t}.{x}" == c for t, x, _ in self.units[p.key])}
        self._what_else(report, list(people.values()), max(differs, key=lambda s: sum(map(bool, differs[s]))))
        report.people = list(people.values())

    def _what_else(self, report: Breach, people: list[Person], seed: int) -> None:
        """Something else of the same people may have left as well: the addresses as they are, and the passwords in hexadecimal. A report that only names the addresses is wrong about it (2026-12-30), so
        everything it does not name is changed. Whatever answer still changes says of whom, and what: people are told apart by what changes, and so are their columns. Where many are mixed in one word, it says what."""
        rest: dict[tuple, set[Cell]] = defaultdict(set)
        by_key = {p.key: p for p in people}
        for p in people:
            for cell in self.units[p.key]:
                if (column := f"{cell[0]}.{cell[1]}") not in p.plain and column not in p.hidden_in:
                    rest[p.key, column].add(cell)
        changed_at = lambda answers: {i for i, x in enumerate(self._differs(answers)) if x}
        for turn in range(3):
            if not rest or not any(any(self._differs(w)) for w in self._worlds([(set().union(*rest.values()), s) for s in self.seeds[:2]])):
                return
            m, by = codes(units := sorted(rest, key=str), random.Random(seed + turn))
            worlds = [self._differs(w) for w in self._worlds([({c for u in units if g in by[u] for c in rest[u]}, seed) for g in range(m)])]
            new, several = defaultdict(set), []
            for i in range(len(self.sent)):
                one, more = decode([w[i] for w in worlds], by)
                for u in one:
                    new[u].add(i)
                several += [(i, x) for x in more]
            if not new and several and len(may := min((x for _, x in several), key=len)) <= _ALONE:
                new |= {u: at for u, at in self._alone({u: rest[u] for u in may}, seed).items() if at}
            for (key, column), at in new.items():
                by_key[key].hidden_in[column] = sorted(at)
                by_key[key].hidden = sorted({*by_key[key].hidden, *at})
                del rest[key, column]
            if not new:
                break
        of: dict[str, set[Cell]] = defaultdict(set)
        for (_, column), cells in rest.items():
            of[column] |= cells
        if len(of) > _ALONE:                        # first those that may have to do with it
            m, by = codes(sorted(of), random.Random(seed))
            at = [changed_at(w) for w in self._worlds([({c for column in of if g in by[column] for c in of[column]}, seed) for g in range(m)])]
            of = {column: cells for column, cells in of.items() if set.intersection(*(at[g] for g in by[column]))}
        if of:
            report.more = {column: sorted(at) for column, w in zip(of, self._worlds([(cells, seed) for cells in of.values()]), strict=True) if (at := changed_at(w))}


def investigate(site: Site, learnt: Learnt, sent: list[Sent], *, seed: int, **more) -> Breach:
    return Investigation(site, learnt, sent, seed=seed, **more).run()
