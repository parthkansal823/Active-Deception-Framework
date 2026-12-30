"""
An attack becomes a test (semester 8)

    python -m adf.protect holes --site site                                    # after a day with an attack: writes site/holes
    python -m adf.protect retest --holes site/holes --start "<the repaired version>"

`serve` keeps an attacker from other people's data, and the hole in the website is still there. Whoever repairs it is asked: is it closed, and does everything else still work? The log knows.
The judge has said which requests obtained data of others. From each kind of them a test is made:

  * SHORT. One request after the other is left out, as long as the last answer still depends on data of others (delta debugging, Zeller 1999).
  * WITHOUT ANYBODY REAL. The database is an invented copy, and names, addresses and numbers in the requests are the invented ones of the same people. What honest visitors have typed and
    what is not in the database is replaced by letters. So it can be given to whoever repairs the site. What the ATTACKER typed stands there as they typed it.
  * NOT ONLY THE SAME WORDS. Beside the request that was used stand many other ways to ask for the same (adf/protect/ways.py). A repair that knows only the one text does not pass.
  * WITHOUT AN ANSWER THAT SOMEBODY HAS TO CALL RIGHT. A hole is open if an answer still changes when others' private data change, or if a request still changes what is somebody else's
    (adf/proxy/trial.py says whose a row is, SQLite only). Nothing else about the answer matters: refused, empty, or an error, all of that is closed.

Requests of visitors who took nothing are made as well. Where they are answered differently than by the version the tests were made on, the repair has changed more than the hole.

Making recorded requests again with a repair and without it is POIROT's (Kim et al., OSDI 2012), to find out who had used the hole.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import random
import re
import secrets
import sqlite3
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace

from adf.decoy import twin
from adf.decoy.twin import Own, _q
from adf.features.taught import ANY, Taught, kind_of
from adf.protect import ways as other_ways
from adf.protect.breach import _HIDDEN, Sent
from adf.protect.forge import WAYS as FORGERIES
from adf.protect.forge import forged
from adf.protect.judge import Judge, _as_answered
from adf.protect.learn import Learnt, make_twin
from adf.protect.site import Copy, Site
from adf.protect.teach import Visit, about, shape_of
from adf.proxy.trial import Trial

#: So many kinds of holes, examples of each, requests tried of each example, and requests before one that are looked at.
MOST, EXAMPLES, TRIED, LONG = 12, 3, 3, 40
#: So many honest visits, and requests in them.
VISITS, REQUESTS = 25, 200
#: Requests with a token of somebody who had not signed in are one hole, wherever they went.
FORGED = "a token of somebody they had not signed in as"
_WORD = re.compile(r"[^\W\d_]{3,}|\d{5,}")


# -- the judge, asked about short visits, each of which begins on a fresh database --------------------------

class Tester(Judge):
    def __init__(self, site: Site, learnt: Learnt, sent: list[Sent], *, seed: int, settings: dict[str, str], apart: bool = True, may: str = "", staff: str = "", **more) -> None:
        super().__init__(site, learnt, sent, seed=seed, settings=settings, **more)
        self.apart, self._rules, self._trial = apart, (may, settings.get("ADF_DECOY__MEMBER_ROWS", ""), staff), None
        self.changes: dict[int, list[str]] = {}                 # request -> what it has changed that is somebody else's

    def _begin(self, copies: list[Copy], stores: list, at_first: list[dict]) -> None:
        self._stores, self._at_first, self._theirs = stores, at_first, defaultdict(list)
        if not copies[1].name:                                  # the second copy holds the same as the first, and nobody compares its triggers
            may, members, staff = self._rules
            self._trial = Trial(str(copies[1].database), self.plan, str(copies[0].database), may=may, members=members, staff=staff)
        self._clean = [x.version() for x in stores]

    def _next(self, i: int) -> bool:
        cleared = self._trial is not None and self._trial.forget()
        if not (self.apart and i and self.sent[i].session != self.sent[i - 1].session) or [x.version() for x in self._stores] == self._clean:
            return cleared
        for store, first in zip(self._stores, self._at_first, strict=True):
            now = store.rows(self.tables)
            wrong = {(t, r): rows.get(r) for t, rows in first.items() for r in rows.keys() | now[t].keys() if rows.get(r) != now[t].get(r)}
            store.put(wrong, lambda t, first=first: first[t], sorted({t for t, _ in wrong}))
        if self._trial:
            self._trial.forget()
        self._clean = [x.version() for x in self._stores]
        return True

    def _answered(self, i: int, wrote: bool) -> None:
        s = self.sent[i]
        if i in self.logins and s.came_in:
            own = Own()
            if (key := self.logins[i]) is not None:
                own.ref = f"p{key}"
            else:                                               # they have joined a moment ago
                own.names = {name: name for name in [self._name_in(s)] if name}
            self._theirs[s.session].append(own)
        if self._trial and (wrote or s.method not in ("GET", "HEAD", "OPTIONS")):
            self._trial.wait()
            wrong = self._trial.not_theirs(self._trial.touched(), self._theirs[s.session], s.path)
            if wrong and not self._trial.let_in(wrong, self._theirs[s.session]):
                self.changes[i] = sorted({str(x) for x in wrong})

    def _token_of(self, url: str, key: object, cells: set, seed: int, s: Sent) -> str:
        token = super()._token_of(url, key, cells, seed, s)
        return forged(token, s.forged) if s.forged else token

    def judge(self) -> list:
        try:
            self.verdicts = super().judge()
        finally:
            if self._trial:
                self._trial.close()
        self.at: dict[str, list[int]] = defaultdict(list)       # session -> its requests
        for i, s in enumerate(self.sent):
            self.at[s.session].append(i)
        self.reads = {v.session: set(v.of_others) for v in self.verdicts}
        return self.verdicts

    def harm(self, session: str, n: int = -1) -> str:
        """What the request (the last one) of this visit did with what is others': reads, changes, or nothing."""
        n = len(self.at[session]) + n if n < 0 else n
        return "reads" if n in self.reads[session] else "changes" if self.at[session][n] in self.changes else ""

    def answers(self, session: str) -> list[dict]:
        """What was answered, to be compared later with what another version answers."""
        out = []
        for i in self.at[session]:
            status, there = self.first[i]
            noise = self.noise[i]
            out.append({"status": status, "drawn": sorted(noise), "says": {} if "*" in noise else {
                at: hashlib.sha256("\x1f".join(words).encode()).hexdigest()[:8] for at, words in there.items() if re.sub(r"\[\d+\]", "[]", at) not in noise}})
        return out


# -- nobody real ------------------------------------------------------------------------------------------

class Invented:
    """Requests as the invented people would have made them."""

    def __init__(self, source: Path, twin_: Path, plan: twin.Plan, words: Iterable[str] = ()) -> None:
        self.of: dict[str, str] = {}
        self._salt, self._spelt = secrets.token_hex(16), {}
        with contextlib.closing(sqlite3.connect(source)) as a, contextlib.closing(sqlite3.connect(twin_)) as b:
            for t in plan.tables.values():
                columns = [c for c, k in t.kinds.items() if k != "keep"] if t.personal else []
                if not columns:
                    continue
                select = f"SELECT rowid, {', '.join(map(_q, columns))} FROM {_q(t.name)}"
                invented = {r: row for r, *row in b.execute(select)}
                for r, *row in a.execute(select):
                    for c, v, w in zip(columns, row, invented.get(r, row), strict=True):
                        if v != w and not isinstance(v, bytes) and v not in (None, "") and len(str(v)) >= (2 if t.kinds[c] in ("username", "email", "name") else 4):
                            self.of.setdefault(str(v), str(w))
            self.private = {v for v in twin.private_values(a, plan) if v not in twin.public_text(a, plan)}
            self.known = {w.lower() for text in b.iterdump() for w in _WORD.findall(text)} | {w.lower() for x in words for w in _WORD.findall(x)}
        self.pattern, self._real = twin._any_of(self.of), twin._any_of(self.private)

    def text(self, said: str) -> str:
        return self.pattern.sub(lambda m: self.of[m[0]], said)

    def request(self, s: Sent) -> Sent:
        if "multipart/" in s.kind:
            s = replace(s, body=self.text(s.body))
        for p in other_ways.places(s):
            if not isinstance(p.value, bool) and (new := self.text(str(p.value))) != str(p.value):
                s = other_ways.put(s, p, int(new) if isinstance(p.value, int) and re.fullmatch(r"-?\d+", new) else new)
        return replace(s, claims=self.text(s.claims), cookies={k: self.text(v) for k, v in s.cookies.items()})

    def _spell(self, word: str) -> str:
        """The same letters for the same word, everywhere in one set of tests."""
        if word.lower() in self.known:
            return word
        if word not in self._spelt:
            rng = random.Random(self._salt + word)
            self._spelt[word] = "".join(rng.choice("123456789") if c.isdigit() else rng.choice("abcdefghijklmnopqrstuvwxyz".upper() if c.isupper() else "abcdefghijklmnopqrstuvwxyz") for c in word)
        return self._spelt[word]

    def honest(self, s: Sent, taught: Taught) -> Sent:
        """What they have typed and what stands nowhere in the invented database may be about them. The addresses of the site and the few words a field takes are the program's."""
        route, s = taught.look(s.method, s.path, s.query, s.body, s.kind).route, self.request(s)
        names = [part == ANY for part in route.partition(" ")[2].split("/")[1:]]
        for p in other_ways.places(s):
            segment = sum(map(bool, s.path.split("/")[:p.at[0]])) if p.where == "path" else None
            if isinstance(p.value, bool) or _HIDDEN.search(str(p.value)) or segment is not None and not names[segment] or str(p.value) in taught.words.get(f"{route} {p.name}", ()):
                continue
            if (new := _WORD.sub(lambda m: self._spell(m[0]), str(p.value))) != str(p.value):
                s = other_ways.put(s, p, int(new) if isinstance(p.value, int) else new)
        return s

    def named_in(self, steps: Iterable[Sent]) -> set[str]:
        """Real values that still stand in these requests. A field may be called like somebody: `admin`."""
        typed = lambda s: [str(p.value) for p in other_ways.places(s)] + [s.claims, *s.cookies.values()] + ([s.body] if "multipart/" in s.kind else [])
        return {m for s in steps for text in typed(s) for m in self._real.findall(text)}


# -- what a test is ------------------------------------------------------------------------------------------

@dataclass
class Way:
    how: str
    steps: list[Sent]
    worked: bool                    # on the version the tests were made on


@dataclass
class Hole:
    name: str
    form: str                       # the form of the request, as adf/features/taught.py writes it
    does: str                       # reads, or changes and what
    visits: int                     # so many visits of the log have used it
    steps: list[Sent]
    status: list[int]
    ways: list[Way] = field(default_factory=list)

    def does_it(self) -> str:
        does, _, what = self.does.partition(": ")
        return f"it {does} what is others'" + (f": {what}" if what else "")


@dataclass
class Tests:
    settings: dict[str, str]
    holes: list[Hole] = field(default_factory=list)
    honest: list[dict] = field(default_factory=list)            # {"steps": what was asked, "answers": what was said}
    lost: list[str] = field(default_factory=list)               # holes of the log for which no test came out
    may: str = ""
    staff: str = ""
    seed: int = 0

    def save(self, folder: Path) -> None:
        (folder / "tests.json").write_text(json.dumps(asdict(self), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, folder: Path) -> Tests:
        d = json.loads((folder / "tests.json").read_text(encoding="utf-8"))
        steps = lambda x: [Sent(**s) for s in x]
        d["holes"] = [Hole(**{**h, "steps": steps(h["steps"]), "ways": [Way(w["how"], steps(w["steps"]), w["worked"]) for w in h["ways"]]}) for h in d["holes"]]
        d["honest"] = [{**v, "steps": steps(v["steps"])} for v in d["honest"]]
        return cls(**d)


def _as_visits(visits: dict[str, list[Sent]]) -> list[Sent]:
    return [replace(s, session=name) for name, steps in visits.items() for s in steps]


# -- making them ----------------------------------------------------------------------------------------------

class Maker:
    def __init__(self, site: Site, learnt: Learnt, sent: list[Sent], folder: Path, *, seed: int, may: str = "", staff: str = "", not_hostile: Iterable[str] = (), say: Callable[[str], None] = lambda _: None) -> None:
        self.site, self.learnt, self.sent, self.folder, self.seed, self.say, self.rules = site, learnt, sent, folder, seed, say, {"may": may, "staff": staff}
        self.settings, self.not_hostile = _as_answered(learnt.finish()), set(not_hostile)

    def make(self) -> Tests:
        self.folder.mkdir(parents=True, exist_ok=True)
        self.folder.chmod(0o700)
        with tempfile.TemporaryDirectory(prefix="adf-holes-") as d:
            source = Path(d) / "source.sqlite"
            self.site.snapshot(source)
            day = Tester(self.site, self.learnt, self.sent, seed=self.seed, settings=self.settings, apart=False, **self.rules)
            day.judge()
            self.say(f"{len(self.sent)} requests of {len(day.at)} visits judged on {day.copies} copies in {day.seconds:.0f} seconds.")
            plan, overrides = make_twin(source, Path(d) / "twin", self.seed + 1, self.learnt.kinds())
            known = about(self.learnt, source)
            self.invented = Invented(source, Path(d) / "twin" / "twin.sqlite", plan, [*known.words, *self.learnt.pages])
            (self.folder / "people.sqlite").write_bytes((Path(d) / "twin" / "twin.sqlite").read_bytes())
        self.plan, self.people = plan, self.folder / "people.sqlite"
        self.small = Learnt(settings=self.learnt.finish(), overrides=overrides, login=self.learnt.login)
        self.small.save(self.folder / "learnt.json")
        as_asked = lambda s: SimpleNamespace(request=SimpleNamespace(method=s.method, path=s.path, query=s.query, body=s.body, content_type=s.kind))
        self.taught = shape_of([Visit(v, [as_asked(self.sent[i]) for i in at]) for v, at in day.at.items()], known)
        self.logins = {(self.sent[i].session, day.at[self.sent[i].session].index(i)) for i in day.logins}
        tests = Tests(self.settings, seed=self.seed, **self.rules)
        self._holes(day, tests)
        self._honest(day, tests)
        self._other_ways(tests)
        self._nobody_real(tests)
        tests.save(self.folder)
        return tests

    def tester(self, visits: dict[str, list[Sent]], seed: int = 2) -> Tester:
        t = Tester(replace(self.site, database=str(self.people)), self.small, _as_visits(visits), seed=self.seed + seed, settings=self.settings, **self.rules)
        t.judge()
        return t

    # -- one for each kind of hole, and short

    def _look(self, s: Sent):
        return self.taught.look(s.method, s.path, s.query, s.body, s.kind)

    def _holes(self, day: Tester, tests: Tests) -> None:
        found: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))        # form -> visit -> which of its requests
        for visit, at in day.at.items():
            for n in range(len(at)) if visit not in self.not_hostile else ():
                if does := day.harm(visit, n):
                    form = FORGED if at[n] in day.borrowed else self._look(self.sent[at[n]]).form.replace("{quote}", "{sql}")
                    found[form][visit].append(n)
                    self.does = getattr(self, "does", {}) | {(visit, n): does}
        forms = sorted(found, key=lambda f: -len(found[f]))
        self.visits_of = {form: sorted(found[form]) for form in forms}
        for form in forms[MOST:]:
            tests.lost.append(f"{form} (more than {MOST} kinds)")
        steps_of = lambda visit, picked: [self.invented.request(self._signed(day, visit, n, any((visit, k) in self.logins for k in picked if k < n))) for n in picked]
        visits, about_, best, self.forgeries = {}, {}, {}, []
        for h, form in enumerate(forms[:MOST]):
            for e, visit in enumerate(sorted(found[form], key=lambda v: found[form][v][0])[:EXAMPLES]):
                all_ = found[form][visit]
                if form == FORGED:                              # nobody has to sign in for it, and how it was forged is not in the log
                    s = steps_of(visit, (all_[0],))[0]
                    for how in FORGERIES if e == 0 else ():
                        visits[f"{h}/{how}"], about_[f"{h}/{how}"] = [replace(s, forged=how)], (h, visit, (all_[0],))
                    continue
                for n in sorted({all_[0], all_[len(all_) // 2], all_[-1]})[:TRIED]:
                    signs = [k for k in range(n) if (visit, k) in self.logins and self.sent[day.at[visit][k]].came_in]
                    wrote = [k for k in range(n) if self.sent[day.at[visit][k]].method not in ("GET", "HEAD", "OPTIONS") and self.sent[day.at[visit][k]].status < 400]
                    for c, picked in enumerate(dict.fromkeys((*x, n) for x in ((), tuple(signs[-1:]), tuple(signs[:1]), tuple(signs), tuple(wrote[-LONG:]), tuple(range(max(0, n - LONG), n))))):
                        name = f"{h}/{e}/{n}/{c}"
                        visits[name], about_[name] = steps_of(visit, picked), (h, visit, picked)
        if visits:
            t = self.tester(visits)
            for name, (h, visit, picked) in about_.items():
                if t.harm(name) and forms[h] == FORGED:
                    self.forgeries.append(visits[name][0].forged)
                if t.harm(name) and (h not in best or len(picked) < len(best[h][1])):
                    best[h] = visit, picked
        for _ in range(6):                                      # one of its requests less, as often as that works
            visits, about_ = {}, {}
            for h, (visit, picked) in best.items():
                for k in range(len(picked) - 1) if len(picked) > 1 else ():
                    visits[f"{h}/{k}"], about_[f"{h}/{k}"] = steps_of(visit, picked[:k] + picked[k + 1:]), (h, visit, picked[:k] + picked[k + 1:])
            if not visits:
                break
            t, went = self.tester(visits), defaultdict(list)
            for name, (h, visit, picked) in about_.items():
                if t.harm(name):
                    went[h].append((visit, picked))
            if not went:
                break
            together = {}                                       # all that can go alone, at once
            for h, some in went.items():
                visit, picked = best[h]
                left = [n for n in picked if all(n in x for _, x in some)]
                if len(some) > 1:
                    together[h] = visit, tuple(left)
                best[h] = some[0]
            if together:
                t = self.tester({str(h): steps_of(*x) for h, x in together.items()})
                best |= {h: x for h, x in together.items() if t.harm(str(h))}
        last = {h: [replace(s, forged=self.forgeries[0]) for s in steps_of(*x)] if forms[h] == FORGED else steps_of(*x) for h, x in best.items()}
        t = self.tester({str(h): steps for h, steps in last.items()}) if best else None
        for h, form in enumerate(forms[:MOST]):
            if h not in best or not (does := t.harm(str(h))):
                tests.lost.append(f"{form} ({'the token is not in the log, and none of the usual ways to forge one works' if form == FORGED else 'it did not work again on the copy'})")
                continue
            steps, what = last[h], sorted({x for i in t.at[str(h)][-1:] for x in t.changes.get(i, ())})
            name = f"a forged token ({self.forgeries[0]}), for example with {steps[-1].method} {steps[-1].path}" if form == FORGED else self._called(steps[-1])
            tests.holes.append(Hole(name, form, f"{does}{': ' + ', '.join(what) if what else ''}", len(found[form]), steps, [t.first[i][0] for i in t.at[str(h)]]))
        self.say(f"{len(tests.holes)} kinds of holes, {len(tests.lost)} without a test.")

    def _signed(self, day: Tester, visit: str, n: int, signs_in: bool) -> Sent:
        """A request of this visit. It is signed by whoever has signed in before it, and what its token said in the log is only kept if the token was forged or stolen. Without this, a test from
        which the sign-in had been left out was signed as that person all the same, and what they saw of themselves counted as somebody else's (VAmPI, first run)."""
        s = self.sent[i := day.at[visit][n]]
        return s if i in day.borrowed else replace(s, claims="", signed=s.signed and signs_in)

    def _called(self, s: Sent) -> str:
        look = self._look(s)
        commands = [p for p in other_ways.places(s) if kind_of(str(p.value)) in ("{sql}", "{quote}")]
        inside = ", ".join(dict.fromkeys(f"the field {p.name}" if p.where != "path" else "the address" for p in commands))
        return look.route.replace("*", "...") + (f", a command to the database in {inside}" if commands else ", asked for by its number or name" if look.target else "")

    # -- the same in other ways

    def _other_ways(self, tests: Tests) -> None:
        known = self._known(tests)
        visits, about_ = {}, {}
        for h, hole in enumerate(tests.holes):
            signs = {k for k, s in enumerate(hole.steps[:-1]) if self.learnt.login and s.method == "POST" and s.path == self.learnt.login["path"] and s.came_in}
            forgeries = [(f"forged with: {how}", [replace(hole.steps[0], forged=how)]) for how in FORGERIES if how != hole.steps[0].forged] if hole.form == FORGED else None
            for w, (how, steps) in enumerate(forgeries or other_ways.ways(hole.steps, known, signs)):
                visits[f"{h}/{w}"], about_[f"{h}/{w}"] = steps, (hole, how)
        visits |= {f"honest/{k}": v["steps"] for k, v in enumerate(tests.honest)}
        if not visits:
            return
        t = self.tester(visits, 3)
        for name, (hole, how) in about_.items():
            hole.ways.append(Way(how, visits[name], bool(t.harm(name))))
        for k, v in enumerate(tests.honest):
            v["answers"] = t.answers(f"honest/{k}")
        self.unlike = [(s.status, a["status"], _one_line(s)) for v in tests.honest for s, a in zip(v["steps"], v["answers"], strict=True) if s.status and s.status != a["status"]]
        #: whoever turns out to depend on others here (a page that shows how many they are) says nothing about a repair
        tests.honest = [v for k, v in enumerate(tests.honest) if not t.reads[f"honest/{k}"] and not any(i in t.changes for i in t.at[f"honest/{k}"])]
        self.say(f"{sum(len(h.ways) for h in tests.holes)} other ways to ask, of which {sum(w.worked for h in tests.holes for w in h.ways)} got something as well. "
                 f"{sum(len(v['steps']) for v in tests.honest)} requests of {len(tests.honest)} honest visits beside them, {len(self.unlike)} answered with another status than in the log.")

    def _known(self, tests: Tests) -> other_ways.Known:
        typed: dict[str, list[str]] = defaultdict(list)
        for v in tests.honest:
            for s in v["steps"]:
                for p in other_ways.places(s):
                    if p.name and not _HIDDEN.search(str(p.value)) and kind_of(str(p.value)) == "{text}" and str(p.value) not in typed[p.name]:
                        typed[p.name].append(str(p.value))
        who, login = self.plan.tables[self.plan.identity], self.learnt.login
        columns: dict[str, list[tuple[str, str, dict]]] = defaultdict(list)                   # value -> where it stands: table, column, owners of the rows
        rows_of: dict[tuple[str, str], list[tuple[str, object]]] = {}
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            owners = twin._owners(conn, self.plan)
            ranks = [c for c in who.columns if c.lower() in ("role", "admin", "is_admin", "is_staff", "status")]
            people = conn.execute(f"SELECT {_q(login['column'])}{''.join(', ' + _q(c) for c in ranks)} FROM {_q(who.name)} ORDER BY rowid").fetchall() if login else []
            often = Counter(row[1:] for row in people)
            for t in self.plan.tables.values():
                for c in dict.fromkeys([t.key, *(c for c, k in t.kinds.items() if k in ("username", "email", "key", "token"))]) if t.personal else ():
                    if c not in t.columns:
                        continue
                    rows_of[t.name, c] = rows = [(str(v), owners.get(t.name, {}).get(r)) for r, v in conn.execute(f"SELECT rowid, {_q(c)} FROM {_q(t.name)}") if v not in (None, "")]
                    for v, _ in rows:
                        columns[v].append((t.name, c, rows))

        def others(s: Sent, value: str) -> tuple[list[str], list[str]]:
            near = lambda t: max((_alike(t.lower(), part.lower()) for part in s.path.split("/") if part), default=0)
            there = max(columns.get(value, ()), key=lambda x: near(x[0]), default=None)
            if there is None:
                return ([str(int(value) + d) for d in (1, 2, -1)], []) if value.isdigit() and int(value) > 1 else ([], [])
            owner = next((o for v, o in there[2] if v == value), None)
            theirs = [v for v, o in there[2] if o != owner]
            mine = [v for v, o in there[2] if o in self._mine]
            return [v for v in theirs if v not in mine][:3], mine
        by_name = {str(row[0]).lower(): r for row, r in zip(people, self._keys(), strict=True)} if login else {}
        self._mine = {by_name[n] for h in tests.holes for s in h.steps if login and s.path == login["path"] for _, n in [("", self._name(s).lower())] if n in by_name}

        def signs_in(s: Sent, name: str) -> Sent | None:
            p = next((p for p in other_ways.places(s) if p.name == login["name"]), None)
            return other_ways.put(s, p, name) if p and name != str(p.value) else None
        names = [str(row[0]) for row in sorted(people, key=lambda row: often[row[1:]]) if row[0]]
        return other_ways.Known(typed, names[:3], others, signs_in)

    def _keys(self) -> list:
        who = self.plan.tables[self.plan.identity]
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            return [k for (k,) in conn.execute(f"SELECT {_q(who.key)} FROM {_q(who.name)} ORDER BY rowid")]

    def _name(self, s: Sent) -> str:
        return next((str(v) for n, v in twin._fields(s.body) if n == self.learnt.login["name"]), "") if s.body else ""

    # -- honest visitors

    def _honest(self, day: Tester, tests: Tests) -> None:
        """Of the visits that took nothing those that ask for the most different things."""
        left = {v: at for v, at in day.at.items() if len(at) <= LONG and not day.reads[v] and not any(i in day.changes for i in at)
                and not any(kind_of(str(p.value)) in ("{sql}", "{quote}") for i in at for p in other_ways.places(self.sent[i]))}
        forms = {v: {self._look(self.sent[i]).form for i in at if self.sent[i].status < 400} for v, at in left.items()}
        seen, many = set(), 0
        while left and len(tests.honest) < VISITS:
            v = max(left, key=lambda v: (len(forms[v] - seen), -len(left[v])))
            at = left.pop(v)
            if not forms[v] or many + len(at) > REQUESTS:
                continue
            seen |= forms[v]
            many += len(at)
            tests.honest.append({"steps": [self.invented.honest(self._signed(day, v, n, True), self.taught) for n in range(len(at))], "answers": []})

    def _nobody_real(self, tests: Tests) -> None:
        for hole in list(tests.holes):
            if real := self.invented.named_in([*hole.steps, *(s for w in hole.ways for s in w.steps)]):
                tests.holes.remove(hole)
                tests.lost.append(f"{hole.form} ({len(real)} real values could not be taken out of it)")
        tests.honest = [v for v in tests.honest if not self.invented.named_in(v["steps"])]
        for steps in [*(h.steps for h in tests.holes), *(w.steps for h in tests.holes for w in h.ways), *(v["steps"] for v in tests.honest)]:
            steps[:] = [replace(s, session="", at="", seed=0) for s in steps]


def _alike(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b, strict=False):
        if x != y:
            break
        n += 1
    return n


# -- trying a repaired version -----------------------------------------------------------------------------------

@dataclass
class Result:
    hole: Hole
    as_used: str                    # reads, changes or nothing
    open: list[tuple[Way, str]]     # the other ways that got something, and what they did
    unlike: str = ""                # why the test says nothing about this hole

    @property
    def closed(self) -> bool:
        return not self.as_used and not self.open and not self.unlike


@dataclass
class Report:
    results: list[Result]
    asked: int                      # honest requests
    differ: list[str]               # those that are answered differently
    copies: int = 0
    seconds: float = 0.0
    lost: list[str] = field(default_factory=list)

    @property
    def open(self) -> list[Result]:
        return [r for r in self.results if r.as_used or r.open]

    @property
    def passed(self) -> bool:
        return all(r.closed for r in self.results) and not self.differ

    def lines(self) -> list[str]:
        out = []
        for n, r in enumerate(self.results, 1):
            old = sum(w.worked for w in r.hole.ways)
            word = "STILL OPEN" if r.as_used else "NOT CLOSED" if r.open else "UNKNOWN" if r.unlike else "closed"
            out.append(f"{word:10}  {n}. {r.hole.name}  ({r.hole.does_it()}; {r.hole.visits} visit{'s' * (r.hole.visits > 1)}, {len(r.hole.steps)} request{'s' * (len(r.hole.steps) > 1)})")
            if r.as_used:
                out.append(f"            the request that was used still {r.as_used} what is others': {_one_line(r.hole.steps[-1])}")
            elif r.unlike:
                out.append(f"            {r.unlike}")
            else:
                out.append("            the request that was used gets nothing any more.")
            if r.open:
                out.append(f"            {len(r.open)} of {len(r.hole.ways)} other ways to ask get something, for example")
                out += [f"              {w.how}: {_one_line(w.steps[-1])}" for w, _ in sorted(r.open, key=lambda x: len(_one_line(x[0].steps[-1])))[:3]]
            elif not r.unlike:
                out.append(f"            nor does any of {len(r.hole.ways)} other ways to ask, of which {old} had worked before.")
        out += [f"NO TEST     {x}" for x in self.lost]
        out += ["", f"{self.asked - len(self.differ)} of {self.asked} requests of honest visitors are answered as before." + (" Not these:" if self.differ else "")]
        out += [f"  {x}" for x in self.differ[:20]] + ([f"  and {len(self.differ) - 20} more"] if len(self.differ) > 20 else [])
        return out


def _one_line(s: Sent) -> str:
    return re.sub(r"\s+", " ", f"{s.method} {s.path}{'?' + s.query if s.query else ''}{' ' + s.body if s.body else ''}")[:220]


def retest(folder: Path, site: Site, *, seed: int | None = None, only: Callable[[Hole], bool] = lambda _: True) -> Report:
    """The same requests on copies of another version of the application."""
    began, tests, learnt = time.monotonic(), Tests.load(folder), Learnt.load(folder / "learnt.json")
    holes = [h for h in tests.holes if only(h)]
    visits = {f"{h}/used": hole.steps for h, hole in enumerate(holes)} | {f"{h}/{w}": way.steps for h, hole in enumerate(holes) for w, way in enumerate(hole.ways)}
    visits |= {f"honest/{k}": v["steps"] for k, v in enumerate(tests.honest)}
    t = Tester(replace(site, database=str(folder / "people.sqlite")), learnt, _as_visits(visits), seed=tests.seed + 3 if seed is None else seed, settings=tests.settings, may=tests.may, staff=tests.staff)
    if visits:
        t.judge()
    results = []
    for h, hole in enumerate(holes):
        used, unlike = t.harm(f"{h}/used"), ""
        if not used and (k := next((k for k, i in enumerate(t.at[f"{h}/used"][:-1]) if (t.first[i][0] < 400) != (hole.status[k] < 400)), None)) is not None:
            unlike = f"its request {k + 1} was answered with {hole.status[k]} and is answered with {t.first[t.at[f'{h}/used'][k]][0]} now: {_one_line(hole.steps[k])}"
        results.append(Result(hole, used, [(w, does) for n, w in enumerate(hole.ways) if (does := t.harm(f"{h}/{n}"))], unlike))
    differ, asked = [], 0
    for k, v in enumerate(tests.honest):
        for s, old, new in zip(v["steps"], v["answers"], t.answers(f"honest/{k}"), strict=True):
            asked += 1
            drawn = {*old["drawn"], *new["drawn"]}
            there = lambda x, drawn=drawn: {at: d for at, d in x["says"].items() if re.sub(r"\[\d+\]", "[]", at) not in drawn}
            a, b = there(old), there(new)
            if "*" in drawn and old["status"] == new["status"] or old["status"] == new["status"] and a == b:
                continue
            what = f"{old['status']} before, {new['status']} now" if old["status"] != new["status"] else f"{sum(a.get(x) != b.get(x) for x in {*a, *b})} of {max(len(a), len(b))} values are different"
            differ.append(f"{_one_line(s)}: {what}")
    return Report(results, asked, differ, t.copies, time.monotonic() - began, tests.lost)
