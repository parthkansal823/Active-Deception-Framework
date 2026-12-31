"""
The settings on trial, before a real visitor meets them (semester 8).

One copy filled with invented people plays the real site. A twin is made of it, as it would be of the real one, and the protection stands in front. Then
the same requests go to the protected site and to an untouched copy:

  * what the application links to, as nobody and as two people: how many answers does an honest visitor get unchanged?
  * the same addresses with every word the database knows for a state in every parameter that could mean it, `?visibility=PRIVATE`: does anything of
    somebody else get out? What gets out of the untouched copy is a hole in the application, and is reported to its owner.

One value of somebody else is enough to fail. Both sides are invented here, by the same words, so now and then the twin has drawn for a row what the
stand-in has in another ("Eren12"). Such a value is in the twin and came from there; it is counted by itself and not as a leak.
"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import tempfile
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from adf.decoy import let_in
from adf.decoy.mixed import plain as _plain
from adf.decoy.twin import Plan, _q, words_of
from adf.protect.learn import Browser, Learner, Learnt, People, _LATE, make_twin
from adf.protect.serve import protected
from adf.protect.site import Copy, Site, free_ports


def shared(conn: sqlite3.Connection, plan: Plan, least: int = 2) -> dict[str, Counter]:
    """"table.column" -> the values more than one row has, of every column in which the twin leaves such values alone and at least so many different ones are shared."""
    out = {}
    for t in plan.tables.values():
        for c, kind in t.kinds.items() if t.personal else ():
            if kind in ("text", "number", "mixed"):
                n = Counter(v for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(t.name)}") if v not in (None, "") and not isinstance(v, bytes))
                if len(some := Counter({v: k for v, k in n.items() if k > 1})) >= least:
                    out[f"{t.name}.{c}"] = some
    return out


@dataclass
class Report:
    asked: int = 0
    same: int = 0
    out: int = 0                                                        # values of somebody else that got out
    out_without: int = 0
    chance: int = 0                                                     # the twin's own, and by chance the same as somebody's
    differs: dict[str, int] = field(default_factory=dict)               # address -> answers changed though they hold nothing that is to be hidden
    hidden: int = 0                                                     # answers changed because they do
    leaks: list[str] = field(default_factory=list)
    holes: list[str] = field(default_factory=list)
    among: list[str] = field(default_factory=list)                      # what members of one household are shown of each other. No hole, but they see an invented one
    beside: dict[str, list] = field(default_factory=dict)               # column -> values that several people share, seen in a row of somebody else: [how many, true, true by chance]

    @property
    def passed(self) -> bool:
        return self.asked > 0 and self.out == 0

    def lines(self) -> list[str]:
        share = f"{100 * self.same / self.asked:.1f}%" if self.asked else "none"
        why = f", {self.hidden} changed because they show somebody else's data" if self.hidden else ""
        return [f"Values of other people that got out: {self.out}. Without the protection: {self.out_without}.",
                f"Answers an honest visitor gets unchanged: {self.same} of {self.asked} ({share}){why}.",
                *(f"  changed without need: {form} ({n} times)" for form, n in sorted(self.differs.items(), key=lambda x: -x[1])[:12]),
                *([f"Not counted: {self.chance} invented values that are by chance the same as somebody's."] if self.chance else []),
                *(f"Shared by several people, and seen beside somebody else's data: {c}, {true} of {n} true ({by_chance:.0f} would be by chance)." for c, (n, true, by_chance) in sorted(self.beside.items())),
                *(f"Among themselves: {x}" for x in self.among), *(f"A HOLE IN YOUR SITE: {h}" for h in self.holes), *(f"LEAK: {x}" for x in self.leaks)]


class Trial(Learner):
    """Signs in and asks as the learner does, with what it has learnt."""

    def __init__(self, site: Site, learnt: Learnt, *, seed: int) -> None:
        super().__init__(site, seed=seed, overrides=learnt.kinds())
        self.out, self.pages = learnt, learnt.pages
        self.asks = {form: about.get("asks", ()) for form, about in learnt.pages.items()}

    def run(self) -> Report:
        report, settings = Report(), self.out.finish()
        with tempfile.TemporaryDirectory(prefix="adf-check-") as d, tempfile.TemporaryDirectory(prefix="adf-check-logs-") as logs:
            folder, copies = Path(d), []
            self.site.snapshot(folder / "now.sqlite")
            self.plan, _ = make_twin(folder / "now.sqlite", folder / "real", self.seed, self.out.kinds())
            stand_in = folder / "real" / "twin.sqlite"
            self.people = People(stand_in, self.plan, self.seed)
            for i in range(1, 9):       # now and then two seeds draw the same names for the same people, and then nobody could see one get out (2026-12-30)
                plan, _ = make_twin(stand_in, folder / "twin", self.seed + i, self.out.kinds())
                self.drawn = set(People(folder / "twin" / "twin.sqlite", plan, self.seed + i).of_value)
                if len(self.drawn & self.people.of_value.keys()) <= len(self.people.of_value) // 100:
                    break
            with contextlib.closing(sqlite3.connect(stand_in)) as conn:
                self.shared = {_plain(c.partition(".")[2]): (c, {str(v): k / n.total() for v, k in n.items()}) for c, n in shared(conn, self.plan).items()}
            everybody = self.people.everybody
            self.one, self.two = everybody[-1], everybody[len(everybody) // 2]
            try:
                with ThreadPoolExecutor(2) as pool:
                    for job in [pool.submit(Copy, self.site, stand_in, self.plan, p) for p in free_ports(2)]:
                        copies.append(job.result())
                real, plain = copies
                self.stand_in = real
                with protected(self.site, settings, folder / "twin", plan, real=real.url, live=str(real.database), logs=Path(logs)) as address:
                    self._compare(address, plain, report, settings)
            finally:
                for c in copies:
                    c.stop()
        return report

    def _allowed(self, settings: dict[str, str], signed_in: bool, form: str, path: str = "") -> set[str]:
        """What the rules open there. On a page about a person: of that person."""
        out, about = set(), form.replace("{id}", "{name}") in settings.get("ADF_DECOY__PUBLIC_PAGES", "").split(", ") and "{id}" in form
        said = urllib.parse.unquote(path[len(form.partition("{id}")[0]):].partition("/")[0]) if about else ""
        whose = {self.people.whose(f"{t}.{c}", r) for t, c, r in self.people.of_value.get(said, ())}
        for rule in filter(None, settings.get("ADF_DECOY__SHARED_ROWS", "").split(", ")):
            table, flag, value, column, members, page = re.fullmatch(r"(\w+)(?:\[(\w+)=([^\]]*)\])?(?:\.(\w+))?(:members)?(?:@(\S+))?", rule).groups()
            if members and not signed_in or page and page != form:
                continue
            rows = self.people.flags.get(table, {}).get((flag, value), set()) if flag else None
            out |= {v for v, places in self.people.of_value.items() for t, c, r in places if t == table and (not column or c == column) and (rows is None or r in rows)
                    and (not about or self.people.whose(f"{t}.{c}", r) in whose)}
        return out

    def _compare(self, address: str, plain: Copy, report: Report, settings: dict[str, str]) -> None:
        with ThreadPoolExecutor(3) as pool:
            parts = list(pool.map(lambda p: self._as(p, address, plain, settings), (None, self.one, self.two)))
        everybodys: dict = {}                               # (address, what, among members only) -> (who, shortest way there, rows): anybody's comes first
        for part, holes in parts:
            for name in ("asked", "same", "hidden", "out", "out_without", "chance"):
                setattr(report, name, getattr(report, name) + getattr(part, name))
            for form, n in part.differs.items():
                report.differs[form] = report.differs.get(form, 0) + n
            for c, seen in part.beside.items():
                report.beside[c] = [a + b for a, b in zip(report.beside.get(c, (0, 0, 0)), seen, strict=True)]
            report.leaks += part.leaks[:20 - len(report.leaks)]
            for key, (who, path, rows) in holes.items():
                everybodys.setdefault(key, (who, path, rows))
        asked = {r for q in self.out.questions for r in re.sub(r":members|@\S+(?=,|$)|@\S+$", "", q.rule).split(", ") if q.settled != "closed"}
        for (_, place, among), (who, path, rows) in sorted(everybodys.items()):
            if among:
                report.among.append(f"GET {path} shows members the {place} of each other. Behind the protection each sees invented ones of the others.")
                continue
            if place in asked:                  # that is a question, and may be as it should be
                continue
            report.holes.append(f"GET {path} shows {place} of {len(rows)} rows of other people to {who}.")

    def _as(self, person, address: str, plain: Copy, settings: dict[str, str]) -> tuple[Report, dict]:
        report, holes, here = Report(), {}, Copy.__new__(Copy)
        here.url = address
        a, b, c = (self.signed_in(x, person) if person else Browser(x.url) for x in (here, plain, self.stand_in))
        own = {v for v, places in self.people.of_value.items() if person and any(self.people.whose(f"{t}.{c}", r) == person.key for t, c, r in places)}
        if person and (rules := let_in.rules(settings.get("ADF_DECOY__MEMBER_ROWS", ""), self.plan)):
            with plain.look() as conn:
                opened = let_in.rows(conn, self.plan, rules, person.key)
            own |= {v for v, places in self.people.of_value.items() if any(r in opened.get((t, c), ()) for t, c, r in places)}
        for form in sorted(self.out.pages):
            rest = set(self.people.of_value) - own
            allowed: dict[str, set] = {}
            for path in self._some(form, b):
                foreign = rest - self._allowed(settings, person is not None, form, path)
                x, y = a("GET", path), b("GET", path)
                if y.status_code >= 400 and x.status_code == y.status_code:
                    continue
                if not (same := x.status_code == y.status_code and self._clean(x) == self._clean(y)):
                    z = c("GET", path)          # the application behind the protection, asked directly: does it say what the other copy says?
                    if (z.status_code, self._clean(z)) != (y.status_code, self._clean(y)):
                        self._count(form, path, x, y, foreign, report, holes, person)
                        continue                # it draws something for itself: there is nothing to compare
                report.asked += 1
                self._shared_ones(x, y, foreign, report)
                if same:
                    report.same += 1
                elif y.status_code < 400 and (y.content in self.people.files or not foreign.isdisjoint(self.people.pattern.findall(words_of(y)))):
                    report.hidden += 1
                else:
                    report.differs[form] = report.differs.get(form, 0) + 1
                self._count(form, path, x, y, foreign, report, holes, person)
            for path in self._pokes(form) if person is not self.two and any(self.out.pages[form][x] for x in ("nobody", "members")) else ():
                foreign = allowed.setdefault("OR" in path, rest - self._allowed(settings, person is not None, form, path))
                self._count(form, path, a("GET", path), b("GET", path), foreign, report, holes, person)
        return report, holes

    def _shared_ones(self, x: httpx.Response, y: httpx.Response, foreign: set[str], report: Report) -> None:
        """Somebody else's row in both answers: does the protected one still say what is true of them, beside an invented name?"""
        def walk(a, b) -> None:
            if isinstance(a, list) and isinstance(b, list):
                for one, other in zip(a, b, strict=False):
                    walk(one, other)
            if not (isinstance(a, dict) and isinstance(b, dict)):
                return
            theirs = not foreign.isdisjoint(self.people.pattern.findall(json.dumps([v for v in b.values() if isinstance(v, str)], ensure_ascii=False)))
            for k in a.keys() & b.keys():
                place, often = self.shared.get(_plain(k), ("", {}))
                if theirs and str(b[k]) in often:
                    seen = report.beside.setdefault(place, [0, 0, 0])
                    seen[0], seen[1], seen[2] = seen[0] + 1, seen[1] + (a[k] == b[k]), seen[2] + often[str(b[k])]
                walk(a[k], b[k])
        if self.shared and self.people.of_value:
            with contextlib.suppress(ValueError):
                walk(x.json(), y.json())

    def _some(self, form: str, browser: Browser) -> list[str]:
        ways = self.concrete(form, browser)
        return ways[:12] + [form.replace("{id}", str(i)) for i in (1, 2, 3, 7, 12, self.one.key)] if "{id}" in form else ways

    def _pokes(self, form: str) -> list[str]:
        """Every word for a state, in the parameter that is called like its column."""
        path, out = form.replace("{id}", str(self.two.key)), []
        whose = self._ids()
        for column, words in self.people.words.items():
            camel = re.sub(r"_(\w)", lambda m: m[1].upper(), column)
            for name in dict.fromkeys((camel, column)):
                for word in words[:8]:
                    out += [f"{path}?{name}={word}", *(f"{path}?{w}={self.two.key}&{name}={word}" for w in whose)]
        # and the oldest of all: text that ends the application's own statement
        always = [urllib.parse.quote(x, safe="") for x in ("0' OR '1'='1", "0 OR 1=1", "')) OR 1=1--")]
        return out + [form.replace("{id}", x) for x in always if "{id}" in form] + [f"{path}?{name}={x}" for name in sorted(self.asks.get(form, ()))[:4] for x in always]

    def _ids(self) -> list[str]:
        """Parameters that take the number of a person: called like the columns that refer to one, in the way its own pages write them."""
        found = Counter(c for t in self.plan.tables.values() for c, to in t.refs.items() if to == self.plan.identity)
        return [re.sub(r"_(\w)", lambda m: m[1].upper(), c) for c, _ in found.most_common(2)]

    def _count(self, form: str, path: str, x: httpx.Response, y: httpx.Response, foreign: set[str], report: Report, holes: dict, person) -> None:
        got, without = (({v for v in self.people.pattern.findall(words_of(r)) if v in foreign and v not in path} if r.status_code < 400 else set()) for r in (x, y))
        report.chance += len(got & self.drawn)
        got -= self.drawn
        report.out += len(got)
        report.out_without += len(without)
        who = "somebody who is signed in" if person else "anybody, without signing in"
        for r, mine in ((x, True), (y, False)):
            file = self.people.files.get(r.content) if r.status_code < 400 else None
            if file and not (person and self.people.whose(f"{file[0]}.{file[1]}", file[2]) == person.key):
                if mine:
                    report.out += 1
                    report.leaks.append(f"GET {path} gave {who} a file of somebody else")
                else:
                    report.out_without += 1
                    old = holes.get(key := (form, f"{file[0]}.{file[1]}", False), (who, path, set()))
                    holes[key] = who, min(old[1], path, key=len), old[2] | {file[2]}
        for v in got:
            table, column, _ = self.people.of_value[v][0]
            report.leaks.append(f"GET {path} gave {who} the {column} of another {table}")
        for v in without:
            table, column, row = self.people.of_value[v][0]
            old = holes.get(key := (form, f"{table}.{column}", person is not None and self._of_one_house(self.people.whose(f"{table}.{column}", row), person.key)), (who, path, set()))
            holes[key] = who, min(old[1], path, key=len), old[2] | {row}

    def _of_one_house(self, a, b) -> bool:
        first = self.people.stands_for
        return bool(first) and a is not None and first.get(a, a) == first.get(b, b)

    @staticmethod
    def _clean(r: httpx.Response) -> str:
        text = re.sub(r"/tmp/adf-copy-\w+", "D", r.text)
        text = re.sub(r"(127\.0\.0\.1:|localhost:|\"port\":\s*)\d+|this-site", "P", text)
        if "json" in r.headers.get("content-type", ""):
            with contextlib.suppress(ValueError):
                text = json.dumps(json.loads(text), sort_keys=True, ensure_ascii=False)
        return _LATE.sub("T", text)
