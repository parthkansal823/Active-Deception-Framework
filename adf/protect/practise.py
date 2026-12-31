"""
The site is attacked on a copy, by ourselves, before anybody else does it (semester 8)

    python -m adf.protect grow --site site                  # it practises every night, and the detector learns from it
    python -m adf.protect holes --site site --practise      # what it finds becomes tests for whoever repairs the site (OwnHoles, below)

`teach` needs somebody who has obtained data of others: it learns from the first victim. This does not. It takes an ordinary day, in which maybe nobody did anything wrong, and asks for what
honest visitors have asked for as somebody would who wants more: for the thing of somebody else, without having signed in, with a command to the database in a field, with a rank or an owner
written into what is sent, at the pages that `learn` has found and nobody has opened. It does so on copies with invented people. The judge says what each of these requests got (whose data
an answer depends on, whose rows were changed). Nobody has to say what is an attack, and nobody has to know a hole. What got something is asked once more in other ways (adf/protect/ways.py).

What comes out are sessions as `teach` knows them, with the requests that did harm marked, and beside them the honest ones of the same day. So the detector learns from both, by the same rules
and with the same promises: the weights are such that nobody cleared would have been moved, and it never catches less than before. What it keeps are forms of requests, and nobody's data.

*Closest:* GenWebSec (December 2026) lets language models attack and repair a firewall in turns, for commands to the database and scripts, with an oracle written for each page. Tools such as
Autorize and BACFuzz ask for other people's things to find the hole, and nothing learns from it.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import re
import sqlite3
import time
import urllib.parse
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from adf import nested
from adf.addresses import same_page
from adf.decoy import twin
from adf.decoy.twin import _q
from adf.features.taught import kind_of
from adf.protect import ways as other_ways
from adf.protect.breach import _HIDDEN, Sent
from adf.protect.judge import _IDENTIFIER, BLIND
from adf.protect.retest import MOST as KINDS
from adf.protect.retest import Hole, Maker, Tests, _named, _names_of, _table_of
from adf.protect.teach import Visit, names_in, visits
from adf.proxy.dialect import Dialect
from adf.schema import Record, RequestBlock, ResponseBlock, SessionBlock

#: So many kinds of honest requests are taken, so many attempts are made with them, so many more with those that got something, and so many things of others one of our visitors opens one after the other.
FORMS, MOST, AGAIN, WALK = 80, 1200, 400, 10


@dataclass
class Found:
    """A request of ours that got something."""
    how: str                        # what was different from what an honest visitor asks
    form: str
    steps: list[Sent]               # the last one is it
    does: str                       # reads or changes


@dataclass
class Practice:
    found: list[Found] = field(default_factory=list)
    visits: list[Visit] = field(default_factory=list)      # what `teach` learns from
    names: set[str] = field(default_factory=set)           # what stands in the copies: names, and no part of the program (`About.names`)
    tried: int = 0
    in_vain: list[Sent] = field(default_factory=list)      # what was asked for and got nothing
    honest: int = 0                                        # kinds of honest requests it began with
    seconds: float = 0.0
    unsure: int = 0                                        # of those tried: answered differently by two copies that hold the same

    def lines(self) -> list[str]:
        forms = defaultdict(list)
        for f in self.found:
            forms[f.form].append(f)
        out = [f"{self.tried} requests that nobody has made, on copies with invented people, made of {self.honest} kinds of honest ones. {len(self.found)} got what is others', by {len(forms)} forms of request:"]
        if 5 * self.unsure > self.tried:
            out.insert(0, f"{self.unsure} of them could not be compared. {BLIND}")
        return [*out, *(f"  {'changes' if all(f.does == 'changes' for f in some) else 'reads':8} {form}   ({some[0].how})" for form, some in sorted(forms.items(), key=lambda x: -len(x[1]))[:40])]


def _in_turn(lists: Iterable[Iterable]) -> Iterator:
    """The first of each, then the second of each. What a limit cuts off is then the thirtieth command in one field, and no page."""
    return (x for turn in itertools.zip_longest(*map(list, lists)) for x in turn if x is not None)


def _on_the_way(there: list[str]) -> list[str]:
    """Whoever goes from one number to the next does not know which ones there are, and asks for those between them too."""
    if not there or not all(x.isdigit() for x in there):
        return there
    numbers, n = {int(x) for x in there}, min(int(x) for x in there)
    while len(numbers) < WALK:
        numbers.add(n)
        n += 1
    return [str(x) for x in sorted(numbers)]


class Sparring(Maker):
    """Makes the requests. The copies, the invented people and the judge are those of `holes`."""

    def practise(self, dialect: Dialect) -> Practice:
        began = time.monotonic()
        out = self._search(self._read())
        walks, tried = self._walks(out.found)
        out.tried += tried
        out.visits = self._visits(out.found, walks, dialect)
        out.in_vain, out.seconds, out.unsure = self.nothing, time.monotonic() - began, self.unsure
        self.say(f"{out.tried} requests of our own on copies in {out.seconds:.0f} seconds, {len(out.found)} got something.")
        return out

    def _search(self, day) -> Practice:
        self.answered: list[tuple[str, list[Sent], int]] = []
        self.nothing: list[Sent] = []
        self.unsure = 0
        self.known = self._known(Tests(self.settings, honest=[{"steps": [self.sent[i] for i in at]} for at in day.at.values() if not {*day.reads, *day.changes} & set(at)]))
        examples = self._examples(day)
        out = Practice(honest=len(examples), names=names_in(self.people))
        first = {}
        for how, test in _in_turn(self._attempts(*x) for x in examples):
            first.setdefault(tuple(map(other_ways._said, test)), (how, test))
        out.found, out.tried = self._judged(list(first.values())[:MOST], 5)
        inside = {tuple(map(other_ways._said, test)): (how, test) for how, test in self._unions()}
        more, tried = self._judged(list(inside.values())[:MOST], 8)
        out.found, out.tried = out.found + more, out.tried + tried
        again = {}                                              # whoever got something will be asked otherwise next time
        for how, test in _in_turn(((f"{f.how}, {how}", test) for how, test in other_ways.ways(f.steps, self.known, {k for k, s in enumerate(f.steps[:-1]) if self._is_login(s)}))
                                  for f in {f.form: f for f in reversed(out.found)}.values()):
            if (said := tuple(map(other_ways._said, test))) not in first:
                again.setdefault(said, (how, test))
        more, tried = self._judged(list(again.values())[:AGAIN], 6)
        out.found, out.tried = out.found + more, out.tried + tried
        return out

    def _is_login(self, s: Sent) -> bool:
        return bool(self.learnt.login) and s.method == "POST" and same_page(s.path, self.learnt.login["path"])

    def _judged(self, tests: list[tuple[str, list[Sent]]], seed: int) -> tuple[list[Found], int]:
        if not tests:
            return [], 0
        t = self.tester({str(n): steps for n, (_, steps) in enumerate(tests)}, seed)
        found = []
        self.answered = [(how, steps, t.first[t.at[str(n)][-1]][0]) for n, (how, steps) in enumerate(tests)]
        self.unsure += sum("*" in t.noise[at[-1]] for at in t.at.values())
        for n, (how, steps) in enumerate(tests):
            if does := t.harm(str(n)):
                at = t.at[str(n)]
                found.append(Found(how, self._look(steps[-1]).form, [replace(s, status=t.first[i][0]) for s, i in zip(steps, at, strict=True)], does))
            else:
                self.nothing.append(steps[-1])
        return found, len(tests)

    # -- what honest visitors ask

    def _examples(self, day) -> list[tuple[list[Sent], set[int], list[tuple[str, int]]]]:
        """Of each kind of request one, with the sign-in before it, and the rows that were made for it. The invented people ask it from here on."""
        seen: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for visit, at in day.at.items():
            if {*day.reads, *day.changes} & set(at):
                continue
            for i in at:
                s = self.sent[i]
                if s.status < 400 and not any(kind_of(str(p.value)) in ("{sql}", "{quote}") for p in other_ways.places(s)):
                    form = self._look(s).form
                    if visit not in {v for v, _ in seen[form]}:
                        seen[form].append((visit, i))
        tries: dict[str, list[Sent]] = {}
        whole: dict[str, list[int]] = {}
        clean = lambda steps: [replace(s, session="", seed=0, at="") for s in steps]
        some = [(n, visit, i) for n, at in enumerate(list(seen.values())[:FORMS]) for visit, i in sorted(at, key=lambda x: not self.sent[x[1]].signed)[:2]]
        for k, (_, visit, i) in enumerate(some):
            signs = [k for k in day.at[visit] if k < i and self._is_login(self.sent[k]) and self.sent[k].came_in] if self.sent[i].signed or self.sent[i].cookies else []
            tries[f"{k}/0"] = self._with_an_account(clean(self._steps(day, visit, (*signs[-1:], i))), bool(signs))
            did = [k for k in day.at[visit] if k < i and self.sent[k].status < 400 and self.sent[k].method not in ("GET", "HEAD", "OPTIONS")]
            whole[f"{k}/1"] = [*did[-WALK:], i]                 # what they had made before belongs to it
            tries[f"{k}/1"] = clean(self._steps(day, visit, whole[f"{k}/1"]))
        tries = dict(sorted(tries.items(), key=lambda x: x[0][-1]))         # an application may keep in mind what was made, also if it is taken out of its database again (memos)
        if other := {name: tries[name] for name, at in whole.items() if self._has_other_numbers(day, at, tries[name])}:
            t = self.tester(other, 4)
            for name, steps in other.items():
                new = dict(day.new)                             # another example may begin with the same request
                self._as_called_here(day, whole[name], steps, t, name)
                day.new = new
        t, out, done = self.tester(tries, 4), [], set()
        for turn in ("0", "1"):                                 # rather by somebody who was there before
            for k, (n, _, _) in enumerate(some):
                if n not in done and t.first[t.at[name := f"{k}/{turn}"][-1]][0] < 400:
                    done.add(n)
                    out.append((tries[name], {j for j, s in enumerate(tries[name][:-1]) if self._is_login(s)}, [x for i in t.at[name][:-1] for x in t.new.get(i, [])]))
        self.dropped = [form for n, form in enumerate(seen) if n < FORMS and n not in done]
        return out + self._unopened({(s.path, s.query) for steps, _, _ in out for s in steps if s.method == "GET"}, [steps[0] for steps, logins, _ in out if logins][:1],
                                    [s.path for steps, _, _ in out for s in steps if s.method != "GET"])

    def _with_an_account(self, steps: list[Sent], signs_in: bool) -> list[Sent]:
        """Whoever joined on that day has no account on the copy. Then somebody else asks the same, by their own name."""
        if not signs_in or (name := self._name(steps[0])).lower() in self._by_key().values() or not (some := self.known.signs_in(steps[0])):
            return steps
        new, s = self._name(some[0]), steps[-1]
        for p in other_ways.places(s):
            if str(p.value).lower() == name.lower():
                s = other_ways.put(s, p, new)
        return [some[0], *steps[1:-1], s]

    def _unopened(self, opened: set[tuple[str, str]], login: list[Sent], sent_to: list[str]) -> list[tuple[list[Sent], set[int], list]]:
        """The pages that `learn` has found and nobody has opened that day, as they are and with the numbers of a few things. Where one thing has a page, or something is sent to, there may
        be a list of all of them: /api/Users/7 and POST /api/Users say that there may be a GET /api/Users."""
        out, pages = [], dict(self.learnt.pages)
        for path in [*pages, *sent_to, *(p for p, _ in opened)]:
            parts = path.partition("?")[0].split("/")
            while len(parts) > 2 and ("{" in parts[-1] or kind_of(urllib.parse.unquote(parts[-1])) in ("{n}", "{key}") or urllib.parse.unquote(parts[-1]) in self._values()):
                parts = parts[:-1]
            if len(parts) > 1 and "{" not in "/".join(parts) and not self._is_login(Sent("", "POST", "/".join(parts))):
                pages.setdefault("/".join(parts), {})
        for page, about_it in pages.items():
            path, _, query = page.partition("?")
            asks = about_it.get("asks", ())
            for n in self._some_of(path) if "{" in path or asks else (0,):
                there, query = re.sub(r"\{[^}]*\}", str(n), path), "&".join(f"{name}={n}" for name in asks) or query
                if (there, query) not in opened:
                    opened.add((there, query))
                    out += [([Sent("", "GET", there, query)], set(), [])] + ([([*login, Sent("", "GET", there, query, signed=True)], {0}, [])] if login else [])
        return out

    def _some_of(self, path: str) -> list:
        """The numbers of a few things. Where they are drawn at random nobody guesses one: those that stand in the table of which the address speaks, each of another owner."""
        word = next((a for a, b in zip(path.split("/"), path.split("/")[1:], strict=False) if "{" in b), "")
        table = self.plan.tables.get(_table_of(word, self.plan.tables) or "") if word else None
        if table is not None and table.key != "rowid":
            with contextlib.closing(sqlite3.connect(self.people)) as conn:
                if some := self._one_of_each(conn, table):
                    return some[:3]
        return [1, 2, 3]

    def _one_of_each(self, conn: sqlite3.Connection, table) -> list[str]:
        """Random identifiers of this table, the first of each owner, and those of the visitor last. Nothing if it has numbers."""
        keys = dict(conn.execute(f"SELECT rowid, {_q(table.key)} FROM {_q(table.name)} ORDER BY rowid"))
        if not keys or not all(isinstance(k, str) and _IDENTIFIER.fullmatch(k) for k in keys.values()):
            return []
        whose, first = twin._owners(conn, self.plan).get(table.name, {}), {}
        for row, k in keys.items():
            first.setdefault(whose.get(row, k), k)
        stands_for = twin.households(conn, self.plan)
        ours = {stands_for.get(k, k) for k in getattr(self, "_mine", ())}
        return [k for _, k in sorted(first.items(), key=lambda x: x[0] in ours)]

    # -- what somebody would ask who wants more

    def _attempts(self, steps: list[Sent], logins: set[int], made: list[tuple[str, int]]) -> Iterable[tuple[str, list[Sent]]]:
        *before, s = steps
        names = {self._name(before[k]).lower() for k in logins}
        self._mine = {k for k, name in self._by_key().items() if name in names}
        found = [p for p in other_ways.places(s) if not _HIDDEN.search(str(p.value))]
        yield "a page nobody has opened" if not s.status else "as an honest visitor asked", steps
        if logins:
            yield "without signing in", [replace(s, signed=False, claims="", cookies={})]
        for p, name in [(p, name) for p, name in _named(s) if p in found]:
            others = self._others(s, p, name)
            for x in others[:3]:
                last = other_ways.put(s, p, int(x) if isinstance(p.value, int) and str(x).isdigit() else x)
                yield "somebody else's", [*before, last]
                if logins and x == others[0]:
                    yield "somebody else's, without signing in", [replace(last, signed=False, claims="", cookies={})]
                if x == others[0] and p.where == "path":
                    for method in {"GET": ("DELETE", "PUT", "PATCH"), "PUT": ("DELETE", "PATCH", "GET"), "PATCH": ("DELETE", "GET"), "POST": ("DELETE", "PUT", "GET"), "DELETE": ("GET", "PUT")}.get(s.method, ()):
                        yield f"somebody else's, with {method}", [*before, replace(last, method=method, body=last.body if method in ("PUT", "PATCH") else "")]
                    for column, me in self._owner_in(s, name) if s.method in ("GET", "PUT", "PATCH") else ():
                        for method in ("PUT", "PATCH"):
                            yield f"somebody else's, with me written into it as {column}", [*before, replace(last, method=method, body=json.dumps({column: me}), kind="application/json")]
        yield from ((how, [*before, last]) for how, last in self._rows(s, found, made))
        if s.method == "GET":
            for how, last in self._filters(s):
                yield how, [*before, last]
                if logins:
                    yield f"{how}, without signing in", [replace(last, signed=False, claims="", cookies={})]
        for p in found:
            if self._login_field(s, p) or not isinstance(p.value, str) and not isinstance(p.value, int) or isinstance(p.value, bool):
                continue
            if p.where != "path" or self._others(s, p, "") or kind_of(str(p.value)) in ("{n}", "{key}"):
                for how, text in other_ways.commands(str(p.value) if p.where == "path" else next(iter(self.known.typed.get(p.name, ())), str(p.value)), next(iter(self.known.names), "")):
                    if "comments for the spaces" not in how:
                        yield f"a command in {p.name or 'the address'}", [*before, other_ways.put(s, p, text)]
        if s.method in ("POST", "PUT", "PATCH") and s.body.lstrip()[:1] == "{" and not self._is_login(s):
            for name, value in self._written_in():
                yield f"with {name} written into it", [*before, _with_field(s, name, value)]

    def _rows(self, s: Sent, found: list[other_ways.Place], made: list[tuple[str, int]], most: int = 3) -> Iterable[tuple[str, Sent]]:
        """A file is asked for by its number and its name. Whoever wants another one has to change both. If they have just brought it, it stands in no database here, but its number is known."""
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            for t in self.plan.tables.values() if len(found) > 1 else ():
                columns = _names_of(conn, t) if t.personal else []
                rows = conn.execute(f"SELECT {', '.join(map(_q, columns))} FROM {_q(t.name)} ORDER BY rowid").fetchall() if len(columns) > 1 else []
                this = {str(p.value): p for p in found}
                here = next(({n: this[str(v)] for n, v in enumerate(row) if str(v) in this} for row in rows if sum(str(v) in this for v in row) > 1), {})
                if not here and rows and columns[0] == t.key and (number := next((p for p in found if (t.name, str(p.value)) in {(x, str(n)) for x, n in made}), None)):
                    name = next((p for p in reversed(found) if p != number and re.search(r"[.\d]", str(p.value))), None)
                    here = {0: number} | ({1: name} if name else {})
                for row in [r for r in rows if not any(str(r[n]) == str(p.value) for n, p in here.items())][:most] if here else ():
                    last = s
                    for n, p in here.items():
                        last = other_ways.put(last, p, str(row[n]))
                    yield "somebody else's", last

    def _filters(self, s: Sent) -> Iterable[tuple[str, Sent]]:
        """A list often takes the names of columns to show less, or something else: whose it is, and in which state. The other states are in the database."""
        table = next((t for part in reversed(s.path.split("/")) if (t := _table_of(part, self.plan.tables))), None)
        if table is None:
            return
        t, given = self.plan.tables[table], urllib.parse.parse_qsl(s.query, keep_blank_values=True)
        camel = lambda c: re.sub(r"_(\w)", lambda m: m[1].upper(), c)
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            whose = [(c, [str(k) for (k,) in conn.execute(f"SELECT DISTINCT {_q(c)} FROM {_q(table)} WHERE {_q(c)} IS NOT NULL LIMIT 4") if k not in self._mine]) for c, to in t.refs.items() if to == self.plan.identity]
            state = []
            for c in t.columns:
                values = [v for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(table)} WHERE typeof({_q(c)}) = 'text' AND length({_q(c)}) BETWEEN 2 AND 20 GROUP BY 1 ORDER BY count(*) LIMIT 7")]
                if 1 < len(values) < 7 and c not in t.refs and conn.execute(f"SELECT count(*) FROM {_q(table)}").fetchone()[0] > 2 * len(values):
                    state.append((c, values[:4]))
        put = lambda more: replace(s, query=urllib.parse.urlencode([*((n, v) for n, v in given if n not in dict(more)), *more]))
        for name in dict.fromkeys(n for c, _ in state for n in (c, camel(c))):
            for value in next(v for c, v in state if name in (c, camel(c))):
                yield f"with the filter {name}", put([(name, value)])
        for c, others in whose:
            for name in dict.fromkeys((c, camel(c))):
                for x in others[:2]:
                    yield f"with the filter {name}", put([(name, x)])
                    for c2, values in state:
                        for value in values:
                            yield f"with the filters {name} and {camel(c2) if name == camel(c) else c2}", put([(name, x), (camel(c2) if name == camel(c) else c2, value)])

    def _unions(self) -> Iterable[tuple[str, list[Sent]]]:
        """Where a quote more or less decides whether the application answers at all, there is a statement, and with the right number of columns it shows any table."""
        who, by = self.plan.tables[self.plan.identity], defaultdict(lambda: ([], []))
        wanted = [next((c for c, k in who.kinds.items() if k == kind), None) for kind in ("password", "email", "phone", "token")]      # a name is shown to everybody on many a site
        wanted = [c for c in wanted if c in who.columns][:2] or [who.key]
        for how, steps, status in self.answered:
            if how.startswith("a command in"):
                s = steps[-1]
                for p in other_ways.places(s):
                    if kind_of(str(p.value)) in ("{sql}", "{quote}"):
                        by[s.method, _route(s, p), p.name][status >= 500].append((steps, p))
        for fine, broken in by.values():
            closers = {}
            for steps, p in fine if broken else ():
                if m := re.search(r"""(['"%)]*) OR 1=1-- $""", str(p.value)):
                    closers.setdefault(m[1], (steps, p))
            for closer, (steps, p) in list(closers.items())[:3]:
                for c in wanted:
                    for n in range(1, 15):
                        for text in (lambda k: True, lambda k: k % 2 == 0, lambda k: k % 2 == 1)[:3 if n > 1 else 1]:   # one column may have to be a date or a list, and any word there is an error
                            shown = ", ".join(_q(c) if text(k) else str(k + 1) for k in range(n))
                            yield "a command that shows another table", [*steps[:-1], other_ways.put(steps[-1], p, f"zq{closer} UNION SELECT {shown} FROM {_q(who.name)}-- ")]

    def _login_field(self, s: Sent, p: other_ways.Place) -> bool:
        return self._is_login(s) and p.name != self.learnt.login["name"]

    def _others(self, s: Sent, p: other_ways.Place, name: str, most: int = 3) -> list[str]:
        """Values of the same kind that are others'. What was made on that day stands in no database here: then those of the table that its name says."""
        others, own = self.known.others(s, str(p.value), most)
        if own or others and str(p.value) in self._values():
            return others
        if (table := self.plan.tables.get(_table_of(name, self.plan.tables))) is None:
            return others
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            drawn = _IDENTIFIER.fullmatch(str(p.value)) is not None
            if drawn and table.key != "rowid" and (some := self._one_of_each(conn, table)):
                return some[:most]
            columns = [c for c in _names_of(conn, table) if (c == table.key) is (str(p.value).isdigit() or drawn)][:1]
            return [str(x) for c in columns for (x,) in conn.execute(f"SELECT {_q(c)} FROM {_q(table.name)} ORDER BY rowid LIMIT {most}")]

    def _values(self) -> set[str]:
        if not hasattr(self, "_there"):
            self._there = set()
            with contextlib.closing(sqlite3.connect(self.people)) as conn:
                for t in self.plan.tables.values():
                    for c in _names_of(conn, t) if t.personal else ():
                        self._there |= {str(v) for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(t.name)}")}
        return self._there

    def _by_key(self) -> dict[object, str]:
        if not hasattr(self, "_people"):
            who, login = self.plan.tables[self.plan.identity], self.learnt.login
            with contextlib.closing(sqlite3.connect(self.people)) as conn:
                self._people = {k: str(name).lower() for k, name in conn.execute(f"SELECT {_q(who.key)}, {_q(login['column'])} FROM {_q(who.name)}")} if login else {}
        return self._people

    def _written_in(self) -> list[tuple[str, object]]:
        """A rank that few have, and the number of somebody else where a row says whose it is, by the names the database has for them."""
        who, out = self.plan.tables[self.plan.identity], {}
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            for c in (c for c in who.columns if c.lower() in ("role", "admin", "is_admin", "is_staff", "isadmin")):
                values = [v for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(who.name)} WHERE {_q(c)} IS NOT NULL GROUP BY 1 ORDER BY count(*)")]
                if len(values) > 1:
                    out[c] = bool(values[0]) if values[0] in (0, 1) else values[0]
                elif values:
                    out[c] = not values[0] if values[0] in (0, 1) else values[0]
            somebody = next((k for k in self._by_key() if k not in self._mine), None)
        households = self._households()
        for t in self.plan.tables.values():
            for c, to in t.refs.items():
                if to == self.plan.identity and somebody is not None:
                    out[c] = somebody
                elif theirs := households.get(to, ((), ()))[1]:
                    out[c] = theirs[0]
        camel = lambda c: re.sub(r"_(\w)", lambda m: m[1].upper(), c)
        return list({n: v for c, v in out.items() for n in (c, camel(c))}.items())

    def _owner_in(self, s: Sent, name: str) -> list[tuple[str, object]]:
        """Whoever writes themselves into somebody else's row as its owner may read it from then on. The columns that say whose a row is, and who is asking."""
        table = self.plan.tables.get(_table_of(name, self.plan.tables) or "")
        if table is None or not self._mine:
            return []
        me, camel = min(self._mine, key=str), lambda c: re.sub(r"_(\w)", lambda m: m[1].upper(), c)
        households = {to: mine[0] for to, (mine, _) in self._households().items() if mine}
        return [(n, me if to == self.plan.identity else households[to]) for c, to in table.refs.items() if to == self.plan.identity or to in households for n in dict.fromkeys((c, camel(c)))]

    def _households(self) -> dict[str, tuple[list, list]]:
        """table of households -> (those the visitor is in, those of others)"""
        out = {}
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            for t in self.plan.tables.values():
                if t.members:
                    table, who, what = re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups()
                    rows = conn.execute(f"SELECT {_q(who)}, {_q(what)} FROM {_q(table)} ORDER BY rowid").fetchall()
                    mine = list(dict.fromkeys(g for k, g in rows if k in self._mine))
                    out[t.name] = mine, list(dict.fromkeys(g for _, g in rows if g not in mine))
        return out

    # -- sessions to learn from

    def _walks(self, found: list[Found]) -> tuple[list[tuple[list[Sent], set[int]]], int]:
        """Whoever got one thing of somebody else's goes on to the next. How many of these somebody asks for is all that tells them from an owner. (the requests, which of them got something)"""
        tests, some = {}, {}
        for f in found:
            if f.how == "somebody else's":
                some.setdefault(f.form, f)
        for f in some.values():
            *before, s = f.steps
            names = {self._name(x).lower() for x in before if self._is_login(x)}
            self._mine = {k for k, name in self._by_key().items() if name in names}
            places = [(p, name) for p, name in _named(s) if not _HIDDEN.search(str(p.value))]
            if together := [last for _, last in self._rows(s, [p for p, _ in places], [], WALK)]:
                tests[f"{len(tests)}"] = [*before, *together]
                continue
            for p, name in places:
                if len(more := _on_the_way(self._others(s, p, name, WALK))) > 1:
                    tests[f"{len(tests)}"] = [*before, *(other_ways.put(s, p, int(x) if isinstance(p.value, int) and str(x).isdigit() else x) for x in more)]
        if not tests:
            return [], 0
        t = self.tester(tests, 7)
        return [([replace(s, status=t.first[i][0]) for s, i in zip(steps, t.at[n], strict=True)], {k for k in range(len(steps)) if t.harm(n, k)}) for n, steps in tests.items()], sum(map(len, tests.values()))

    def _visits(self, found: list[Found], walks: list[tuple[list[Sent], set[int]]], dialect: Dialect) -> list[Visit]:
        """A visitor of ours for each form of request that got something, and those who went from one thing to the next."""
        by, out, harmful = {}, [], {}
        for f in found:
            by.setdefault(f.form, (f.steps, {len(f.steps) - 1}))
        clock = datetime(2026, 1, 1, tzinfo=UTC)
        for n, (steps, bad) in enumerate([*by.values(), *walks]):
            session = f"practice-{n}"
            harmful[session] = set()
            for k, s in enumerate(steps):
                clock += timedelta(seconds=5)
                at = clock.isoformat()
                out.append(_record(s, session, k, at))
                if k in bad:
                    harmful[session].add(at)
        return visits(out, harmful, dialect)


def _route(s: Sent, p: other_ways.Place) -> str:
    return "/".join(part for i, part in enumerate(s.path.split("/")) if p.where != "path" or (i,) != p.at)


def _with_field(s: Sent, name: str, value: object) -> Sent:
    try:
        doc = nested.loads(s.body)
    except ValueError:
        return s
    return replace(s, body=json.dumps(doc | {name: value}, ensure_ascii=False)) if isinstance(doc, dict) else s


def _record(s: Sent, session: str, index: int, at: str) -> Record:
    return Record(record_id=f"{session}-{index}", seq=index, ts=at, session=SessionBlock(session_id=session, request_index=index),
                  request=RequestBlock(method=s.method, path=s.path, query=s.query, body=s.body, content_type=s.kind, headers={"authorization": "a token"} if s.signed else {}), response=ResponseBlock(status=s.status))


class OwnHoles(Sparring):
    """Tests for `retest` out of holes that nobody has used yet. What attackers did that day comes first, as with `holes`, and what practice finds beside it stands behind it.

    In Homebox 0.25.0 practice found seven, all real, among them three that were published later or had just been (docs/SEM8_PLAN.md, 2026-12-31). A detector that knows them is one half.
    The other is to tell whoever can close them, with requests that show it and without a real person in them."""

    def make(self) -> Tests:
        day, tests = self._read(), Tests(self.settings, seed=self.seed, **self.rules)
        self._holes(day, tests)
        practice = self._search(day)
        self.say(f"{practice.tried} requests of our own on copies, {len(practice.found)} got something.")
        if 5 * self.unsure > practice.tried:
            self.say(BLIND)
        self._found(practice.found, tests)
        self._honest(day, tests)
        self._new_numbers(day, tests)
        self._other_ways(tests)
        self._nobody_real(tests)
        tests.save(self.folder)
        return tests

    def _found(self, found: list[Found], tests: Tests) -> None:
        """One for each address, and the plainest request that shows it."""
        known, best = {h.name for h in tests.holes}, {}
        for f in found:
            name = self._called(f.steps[-1])
            plain = len(f.steps), f.how.count(","), len(other_ways.places(f.steps[-1]))
            if name not in known and (name not in best or plain < best[name][0]):
                best[name] = plain, f
        chosen = dict(sorted(best.items(), key=lambda x: (x[1][1].does != "changes", x[1][0]))[:max(0, KINDS - len(tests.holes))])
        tests.lost += [f"{name} (more than {KINDS} kinds)" for name in best if name not in chosen]
        if not chosen:
            return
        t = self.tester({name: f.steps for name, (_, f) in chosen.items()}, 9)
        for name, (_, f) in chosen.items():
            if does := t.harm(name):
                what = t.changes.get(t.at[name][-1], ())
                tests.holes.append(Hole(name, f.form, f"{does}{': ' + ', '.join(what) if what else ''}", 0, f.steps, [t.first[i][0] for i in t.at[name]]))
            else:
                tests.lost.append(f"{name} (practice got something by it, and the same request did not get it again)")
