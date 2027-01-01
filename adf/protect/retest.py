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

The request of the hole itself may have been of use to somebody, and then the log does not say so: whoever made it is an attacker there. Six of 42 repairs by a language model were passed that took
away a public wall of pictures, or the administrator's list (2027-01-01). Two things are known even so:

  * What the settings say everybody may see on that page (`shared_rows`) must still be shown there.
  * A page that shows everybody's has no owner who could miss it. So somebody who runs the site opens it too. If they got it and do not get it any more, that is a QUESTION to the operator
    and no verdict: the log cannot know whether it is their work.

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
import urllib.parse
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace

from adf.addresses import same_page, tidy
from adf.decoy import twin
from adf.decoy.twin import Own, _q
from adf.features.taught import ANY, Taught, kind_of
from adf.protect import ways as other_ways
from adf.protect.breach import _HIDDEN, Sent
from adf.protect.forge import WAYS as FORGERIES
from adf.protect.forge import forged
from adf.protect.judge import Judge, _as_answered, _plain
from adf.protect.learn import Learnt, make_twin
from adf.protect.site import Copy, Site
from adf.protect.teach import Visit, about, shape_of
from adf.proxy.trial import Trial, ranks_of_staff, staff_in

#: So many kinds of holes, examples of each, requests tried of each example, and requests before one that are looked at.
MOST, EXAMPLES, TRIED, LONG = 12, 3, 3, 40
#: So many honest visits, and requests in them.
VISITS, REQUESTS = 25, 200
FIELDS = 8                      # in so many different fields harmless texts are typed
#: Requests with a token of somebody who had not signed in are one hole, wherever they went.
FORGED = "a token of somebody they had not signed in as"
_WORD = re.compile(r"[^\W\d_]{3,}|\d{5,}")


# -- the judge, asked about short visits, each of which begins on a fresh database --------------------------

class Tester(Judge):
    def __init__(self, site: Site, learnt: Learnt, sent: list[Sent], *, seed: int, settings: dict[str, str], apart: bool = True, may: str = "", staff: str = "", slowly: bool = False, **more) -> None:
        super().__init__(site, learnt, sent, seed=seed, settings=settings, **more)
        self.apart, self._rules, self._trial = apart, (may, settings.get("ADF_DECOY__MEMBER_ROWS", ""), staff), None
        #: Every change in a second of its own. memos sorts by the second in which something was written: two notes of the same second come in one order and two of different seconds in the other
        self.slowly, self._changed_at = slowly, 0.0
        self._for_all = [r.strip() for r in settings.get("ADF_DECOY__SHARED_ROWS", "").split(",") if "@" in r]
        self.changes: dict[int, list[str]] = {}                 # request -> what it has changed that is somebody else's
        self.whose: dict[int, set[tuple[str | None, str]]] = {} # the same, with the account it belonged to
        self.does: dict[int, list[str]] = {}                    # request -> all it has changed
        self.new: dict[int, list[tuple[str, int]]] = {}         # request -> the rows it has added: table, number
        self.resets: set[int] = set()                           # requests by which somebody who was not signed in gave one account another password, and changed nothing else

    def _begin(self, copies: list[Copy], stores: list, at_first: list[dict]) -> None:
        self._stores, self._at_first, self._theirs = stores, at_first, defaultdict(list)
        if not copies[1].name:                                  # the second copy holds the same as the first, and nobody compares its triggers
            may, members, staff = self._rules
            self._trial = Trial(str(copies[1].database), self.plan, str(copies[0].database), may=may, members=members, staff=staff)
        self._clean = [x.version() for x in stores]

    def _who_joined(self, i: int, s: Sent, store) -> None:
        if not self.apart:                                      # each test begins on a fresh database, and nobody has been made a member of anything
            super()._who_joined(i, s, store)

    def _next(self, i: int) -> bool:
        cleared = self._trial is not None and self._trial.forget()
        if self.apart and i and self._test_of(self.sent[i]) != self._test_of(self.sent[i - 1]):
            self._called_here, self._made, self._changed_at = {}, [], 0.0       # what the test before has made is gone, and this one makes its own
        if self.slowly and self.sent[i].method not in ("GET", "HEAD", "OPTIONS") and (now := time.time()) < int(self._changed_at) + 1:
            time.sleep(int(self._changed_at) + 1.02 - now)
        if not (self.apart and i and self._test_of(self.sent[i]) != self._test_of(self.sent[i - 1])) or [x.version() for x in self._stores] == self._clean:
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
        if wrote:
            self._changed_at = time.time()
        if i in self.logins and s.came_in:
            own = Own()
            if (key := self.logins[i]) is not None:
                own.ref = f"p{key}"
            else:                                               # they have joined a moment ago
                own.names = {name: name for name in [self._name_in(s)] if name}
            self._theirs[s.session].append(own)
        if self._trial and (wrote or s.method not in ("GET", "HEAD", "OPTIONS")):
            self._trial.wait()
            touched = self._trial.touched()
            self.does[i] = sorted(str(x) for x in touched if x.table in self.plan.tables and self.plan.tables[x.table].personal)     # counters and the like may change as they please
            self.new[i] = list(dict.fromkeys((x.table, x.row) for x in touched if x.op == "insert"))
            for x in touched:                                   # an account they have made is theirs from then on, also before they sign in
                if x.table == self.plan.identity and x.op == "insert" and x.owner is not None:
                    own = Own()
                    own.ref = f"p{x.owner}"
                    self._theirs[s.session].append(own)
            theirs = self._theirs[s.session]
            if not theirs and not self.apart:                   # they never signed in here, and came with their key
                for key in self.accounts.get(s.session, ()):
                    theirs = [*theirs, own := Own()]
                    own.ref = f"p{key}"
            wrong = self._trial.not_theirs(touched, theirs, s.path)
            if wrong and not self.apart and not theirs and self._new_password(wrong):
                self.resets.add(i)
                return
            if wrong and not self._trial.let_in(wrong, theirs):
                self.changes[i] = sorted({str(x) for x in wrong})
                self.whose[i] = {(x.owner, str(x)) for x in wrong}

    def _new_password(self, wrong: list) -> bool:
        who = self.plan.tables[self.plan.identity]
        secret = {c for c, k in who.kinds.items() if k == "password"}
        return all(x.table == who.name and x.op == "update" and not x.rank and secret & set(x.columns) and all(c in secret or re.search(r"updated|modified|changed", c, re.I) for c in x.columns) for x in wrong) \
            and len({x.row for x in wrong}) == 1

    def _token_of(self, url: str, key: object, cells: set, seed: int, s: Sent) -> str:
        token = super()._token_of(url, key, cells, seed, s)
        return forged(token, s.forged) if s.forged else token

    def judge(self) -> list:
        try:
            self.verdicts = super().judge()
        finally:
            if self._trial:
                self._trial.close()
        by, self.at = defaultdict(list), defaultdict(list)      # by session, and by test: a test may need several visitors
        for i, s in enumerate(self.sent):
            by[s.session].append(i)
            self.at[self._test_of(s)].append(i)
        self.reads = {by[v.session][n] for v in self.verdicts for n in v.of_others}
        for v in self.verdicts:
            v.changed = [n for n, i in enumerate(by[v.session]) if i in self.changes]
            v.unclear = [n for n, i in enumerate(by[v.session]) if i in self.resets]
            v.in_vain = sorted({*v.in_vain, *v.unclear})        # and so it is no example of what honest people do either
        return self.verdicts

    def _test_of(self, s: Sent) -> str:
        return s.session.rpartition("|")[0] if self.apart else s.session

    def altered(self, session: str) -> dict[str, set[str]]:
        """Person -> what of theirs this visitor has changed."""
        called, out = {str(k): self._all_of(k) for k in self.names}, defaultdict(set)
        for i in self.at[session]:
            for owner, what in self.whose.get(i, ()):
                out[called.get(owner, str(owner))].add(what)
        return dict(out)

    def harm(self, test: str, n: int = -1) -> str:
        """What the request (the last one) of this test did with what is others': reads, changes, or nothing."""
        i = self.at[test][n]
        return "reads" if i in self.reads else "changes" if i in self.changes else ""

    def answers(self, test: str) -> list[dict]:
        """What was answered, to be compared later with what another version answers."""
        out = []
        for i in self.at[test]:
            status, there = self.first[i]
            noise = self.noise[i]
            out.append({"status": status, "drawn": sorted(noise), "does": self.does.get(i, []) if self._trial else None, "says": {} if "*" in noise else {
                at: hashlib.sha256("\x1f".join(words).encode()).hexdigest()[:8] for at, words in there.items() if re.sub(r"\[\d+\]", "[]", at) not in noise}})
        return out


    def for_all(self, test: str) -> dict[str, list[str]]:
        """Column -> the values in the last answer that everybody may see on just this page, each as a hash. A page about one person or one thing (`{id}`) may rightly be refused to others."""
        i, out = self.at[test][-1], {}
        status, there = self.first[i]
        rules = [r.partition("@")[0] for r in self._for_all if "{" not in r and tidy(r.partition("@")[2]) == tidy(self.sent[i].path)]
        if status >= 400 or not rules:
            return out
        shown = {" ".join(filter(None, words))[:80] for words in there.values()}
        with contextlib.closing(sqlite3.connect(self.site.database)) as conn:
            for table, flag, value, column in (re.match(r"(\w+)(?:\[(\w+)=([^\]]*)\])?(?:\.(\w+))?", r).groups() for r in rules):
                for c in ([column] if column else self.plan.tables[table].kinds) if table in self.plan.tables else ():
                    rows = conn.execute(f"SELECT DISTINCT {_q(c)} FROM {_q(table)}" + (f" WHERE CAST({_q(flag)} AS TEXT) = ?" if flag else ""), (value,) if flag else ())
                    if found := {x for (v,) in rows if v is not None and len(x := _plain(str(v))) >= 3} & shown:
                        out[f"{table}.{c}"] = sorted(hashlib.sha256(x.encode()).hexdigest()[:12] for x in found)
        return out


def judge_day(site: Site, learnt: Learnt, sent: list[Sent], *, seed: int, settings: dict[str, str] | None = None, may: str = "", staff: str = "", **more) -> Tester:
    """The judge of a whole day who also says who has changed what is others'. `Judge` alone looks at answers only. On Homebox (2026-12-31) three kinds of attackers wrote into other people's
    things and deleted them, were shown nothing, and were cleared. For `teach` they were even examples of honest people."""
    settings = _as_answered(learnt.finish()) if settings is None else settings
    return Tester(site, learnt, sent, seed=seed, settings=settings, apart=False, may=may or settings.get("ADF_DECOY__MAY_CHANGE", ""), staff=staff or settings.get("ADF_DECOY__STAFF_WORDS", ""), **more)


# -- nobody real ------------------------------------------------------------------------------------------

def _itself(said: str, m: re.Match) -> bool:
    """Does the value stand here, or only its digits? A repair that cost 127.0 is not in 127.0.0.1. With 315.2.0.1 in its place no alarm could be set in Homebox,
    practice took the page for one that nobody can use, and its hole stayed open on two days of three (2026-12-31)."""
    return not ("." in m[0] and re.fullmatch(r"[\d.]+", m[0]) and (re.search(r"\d\.$", said[:m.start()]) or re.match(r"\.\d", said[m.end():])))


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
        return self.pattern.sub(lambda m: self.of[m[0]] if _itself(said, m) else m[0], said)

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
        return {m[0] for s in steps for text in typed(s) for m in self._real.finditer(text) if _itself(text, m)}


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
    visits: int                     # so many visits of the log have used it. None: our own practice has found it
    steps: list[Sent]
    status: list[int]
    ways: list[Way] = field(default_factory=list)
    through: bool = False           # the attacker had to come in by another hole, a command where one signs in: closed with that one, or by itself
    for_all: dict[str, list[str]] = field(default_factory=dict)         # column -> what of the answer everybody may see there, as the settings say

    def used(self) -> str:
        return f"{self.visits} visit{'s' * (self.visits > 1)}" if self.visits else "found by practice, used by nobody yet"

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


def _as_visits(tests: dict[str, list[Sent]]) -> list[Sent]:
    """One after the other. In a test the attacker's session is called "", and whoever else is needed for it has another name."""
    return [replace(s, session=f"{name}|{s.session}") for name, steps in tests.items() for s in steps]


# -- making them ----------------------------------------------------------------------------------------------

class Maker:
    def __init__(self, site: Site, learnt: Learnt, sent: list[Sent], folder: Path, *, seed: int, may: str = "", staff: str = "", not_hostile: Iterable[str] = (), settings: dict[str, str] | None = None, say: Callable[[str], None] = lambda _: None) -> None:
        self.site, self.learnt, self.sent, self.folder, self.seed, self.say, self.rules = site, learnt, sent, folder, seed, say, {"may": may, "staff": staff}
        self.settings, self.not_hostile = _as_answered(learnt.finish()) if settings is None else settings, set(not_hostile)

    def make(self) -> Tests:
        day, tests = self._read(), Tests(self.settings, seed=self.seed, **self.rules)
        self._holes(day, tests)
        self._honest(day, tests)
        self._new_numbers(day, tests)
        self._other_ways(tests)
        self._nobody_real(tests)
        tests.save(self.folder)
        return tests

    def _read(self) -> Tester:
        """The day, as the judge sees it, and the invented people who will do the same."""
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
            #: A role that only one of them has is replaced in the copy, for it tells who they are. Then nobody runs the site there, and nobody can ask for what is only theirs.
            with contextlib.closing(sqlite3.connect(source)) as real, contextlib.closing(sqlite3.connect(self.folder / "people.sqlite")) as conn:
                who = plan.tables[plan.identity]
                for key, column, value in ranks_of_staff(real, plan, self.rules["staff"]):
                    conn.execute(f"UPDATE {_q(who.name)} SET {_q(column)} = ? WHERE {_q(who.key)} = ?", (value, key))
                conn.commit()
        self.plan, self.people = plan, self.folder / "people.sqlite"
        self.small = Learnt(settings=self.learnt.finish(), overrides=overrides, login=self.learnt.login)
        self.small.save(self.folder / "learnt.json")
        as_asked = lambda s: SimpleNamespace(request=SimpleNamespace(method=s.method, path=s.path, query=s.query, body=s.body, content_type=s.kind))
        self.taught = shape_of([Visit(v, [as_asked(self.sent[i]) for i in at]) for v, at in day.at.items()], known)
        self.hostile = {self.sent[i].session for i in {*day.reads, *day.changes}}
        return day

    def tester(self, visits: dict[str, list[Sent]], seed: int = 2, nobodys: Iterable[str] = (), slowly: bool = False) -> Tester:
        t = Tester(replace(self.site, database=str(self.people)), self.small, _as_visits(visits), seed=self.seed + seed, settings=self.settings, slowly=slowly, **self.rules)
        t.nobodys = frozenset(nobodys)
        t.judge()
        return t

    # -- one for each kind of hole, and short

    def _look(self, s: Sent):
        return self.taught.look(s.method, s.path, s.query, s.body, s.kind)

    def _holes(self, day: Tester, tests: Tests) -> None:
        found: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))        # form -> visit -> which requests
        for visit, at in day.at.items():
            for n, i in enumerate(at) if visit not in self.not_hostile else ():
                if day.harm(visit, n):
                    found[FORGED if i in day.borrowed else self._look(self.sent[i]).form.replace("{quote}", "{sql}")][visit].append(i)
        forms = sorted(found, key=lambda f: -len(found[f]))
        self.visits_of = {form: sorted(found[form]) for form in forms}
        tests.lost += [f"{form} (more than {MOST} kinds)" for form in forms[MOST:]]
        forms = forms[:MOST]
        #: What somebody may have changed for a later request: every sign-in, and every change that was not refused.
        did = [i for i, s in enumerate(self.sent) if s.status < 400 and s.method not in ("GET", "HEAD", "OPTIONS")]
        best, self.forgeries = {}, []
        # an example is (visit, its requests by number). First what may do of the visit itself, and only where nothing does also what other visitors have done before
        for others_too in (False, True):
            tries: dict[str, tuple[int, str, tuple[int, ...]]] = {}
            visits: dict[str, list[Sent]] = {}
            for h, form in enumerate(forms):
                for e, visit in enumerate(sorted(found[form], key=lambda v: day.at[v].index(found[form][v][0]))[:EXAMPLES] if h not in best else ()):
                    harmful = found[form][visit]
                    if form == FORGED:                          # nobody has to sign in for it, and how it was forged is not in the log
                        s = self._steps(day, visit, harmful[:1])[0]
                        for how in FORGERIES if e == 0 and not others_too else ():
                            visits[f"{h}/{how}"], tries[f"{h}/{how}"] = [replace(s, forged=how)], (h, visit, tuple(harmful[:1]))
                        continue
                    for i in sorted({harmful[0], harmful[len(harmful) // 2], harmful[-1]})[:1 if others_too else TRIED]:
                        for c, pick in enumerate(dict.fromkeys(self._picks(day, visit, i, did, others_too))):
                            name = f"{h}/{e}/{i}/{c}"
                            visits[name], tries[name] = self._steps(day, visit, (*pick, i)), (h, visit, (*pick, i))
            if not visits:
                break
            t = self.tester(visits)
            for name, (h, visit, picked) in tries.items():
                if t.harm(name):
                    if forms[h] == FORGED:
                        self.forgeries.append(visits[name][0].forged)
                    if h not in best or len(picked) < len(best[h][1]):
                        best[h] = visit, picked
        self._shorten(day, best)
        last = {h: [replace(s, forged=self.forgeries[0]) for s in self._steps(day, *x)] if forms[h] == FORGED else self._steps(day, *x) for h, x in best.items()}
        through = self._by_themselves(tests, last)
        t = self.tester({str(h): steps for h, steps in last.items()}) if best else None
        for h, form in enumerate(forms):
            if h not in best or not (does := t.harm(str(h))):
                tests.lost.append(f"{form} ({'the token is not in the log, and none of the usual ways to forge one works' if form == FORGED else 'it did not work again on the copy: it may take something true about a real person'})")
                continue
            steps, what = last[h], t.changes.get(t.at[str(h)][-1], ())
            name = f"a forged token ({self.forgeries[0]}), for example with {steps[-1].method} {steps[-1].path}" if form == FORGED else self._called(steps[-1])
            tests.holes.append(Hole(name, form, f"{does}{': ' + ', '.join(what) if what else ''}", len(found[form]), steps, [t.first[i][0] for i in t.at[str(h)]], through=h in through))
            tests.holes[-1].for_all = t.for_all(str(h))
        self.say(f"{len(tests.holes)} kinds of holes, {len(tests.lost)} without a test.")

    def _by_themselves(self, tests: Tests, last: dict[int, list[Sent]]) -> set[int]:
        """Who has come in by a command where one signs in, as the administrator, may open what is the administrator's. Then the test would stay open until the sign-in is repaired, however
        well this page was (a right repair of Juice Shop was refused for it, 2026-12-31). So it is tried by somebody who signs in as people do. Returned are those where that gets nothing."""
        commands = lambda s: any(kind_of(str(p.value)) in ("{sql}", "{quote}") for p in other_ways.places(s))
        through = {h: [k for k, s in enumerate(steps[:-1]) if self.learnt.login and same_page(s.path, self.learnt.login["path"]) and commands(s)] for h, steps in last.items()}
        known, usual = self._known(tests) if any(through.values()) else None, {}
        for h, at in through.items():
            if at and (some := known.signs_in(last[h][at[0]])):
                usual[h] = [some[0] if k in at else s for k, s in enumerate(last[h])]
        t = self.tester({str(h): steps for h, steps in usual.items()}) if usual else None
        for h, steps in usual.items():
            if t.harm(str(h)):
                last[h], through[h] = steps, []
        return {h for h, at in through.items() if at}

    def _picks(self, day: Tester, visit: str, i: int, did: list[int], others_too: bool) -> list[tuple[int, ...]]:
        """What may have to come before request i."""
        if others_too:                                          # honest visitors and this one, then everybody
            earlier = [k for k in did if k < i]
            return [tuple([k for k in earlier if self.sent[k].session == visit or self.sent[k].session not in self.hostile][-LONG:]), tuple(earlier[-2 * LONG:])]
        before = [k for k in day.at[visit] if k < i]
        signs = [k for k in before if k in day.logins and self.sent[k].came_in]
        return [(), tuple(signs[-1:]), tuple(signs[:1]), tuple(signs), tuple([k for k in before if k in set(did)][-LONG:]), tuple(before[-LONG:])]

    def _shorten(self, day: Tester, best: dict[int, tuple[str, tuple[int, ...]]]) -> None:
        """Leave out what can be left out. All that can go by itself is tried together, which mostly works."""
        whole = set(best)                                       # first other visitors with all they did, later one request after the other
        for _ in range(10):
            visits, tries = {}, {}
            for h, (visit, picked) in best.items():
                others = sorted({self.sent[i].session for i in picked} - {visit})
                units = [{i for i in picked if self.sent[i].session == o} for o in others] if h in whole and len(others) > 1 else [{i} for i in picked[:-1]]
                for k, unit in enumerate(units):
                    left = tuple(i for i in picked if i not in unit)
                    visits[f"{h}/{k}"], tries[f"{h}/{k}"] = self._steps(day, visit, left), (h, visit, left)
            if not visits:
                return
            t, went = self.tester(visits), defaultdict(list)
            for name, (h, visit, left) in tries.items():
                if t.harm(name):
                    went[h].append((visit, left))
            if not went and not whole:
                return
            whole &= went.keys()
            together = {}
            for h, some in went.items():
                visit, picked = best[h]
                if len(some) > 1:
                    together[h] = visit, tuple(i for i in picked if all(i in left for _, left in some))
                best[h] = min(some, key=lambda x: len(x[1]))
            if together:
                t = self.tester({str(h): self._steps(day, *x) for h, x in together.items()})
                best |= {h: x for h, x in together.items() if t.harm(str(h))}

    def _steps(self, day: Tester, visit: str, picked: Iterable[int]) -> list[Sent]:
        """These requests, as the invented people would have made them. What other visitors have typed is replaced where it stands in no database."""
        picked, names, out = list(picked), {visit: ""}, []
        for n, i in enumerate(picked):
            whose = self.sent[i].session
            s = self._signed(day, i, any(self.sent[k].session == whose and k in day.logins for k in picked[:n]))
            s = self.invented.request(s) if whose == visit else self.invented.honest(s, self.taught)
            out.append(replace(s, session=names.setdefault(whose, f"visitor {len(names) + 1}")))
        return out

    def _signed(self, day: Tester, i: int, signs_in: bool) -> Sent:
        """A request of this visit. It is signed by whoever has signed in before it, and what its token said in the log is only kept if the token was forged or stolen. Without this, a test from
        which the sign-in had been left out was signed as that person all the same, and what they saw of themselves counted as somebody else's (VAmPI, first run)."""
        s = self.sent[i]
        return s if i in day.borrowed else replace(s, claims="", signed=s.signed and signs_in)

    def _called(self, s: Sent) -> str:
        look = self._look(s)
        commands = [p for p in other_ways.places(s) if kind_of(str(p.value)) in ("{sql}", "{quote}")]
        inside = ", ".join(dict.fromkeys(f"the field {p.name}" if p.where != "path" else "the address" for p in commands))
        return look.route.replace("*", "...") + (f", a command to the database in {inside}" if commands else ", asked for by its number or name" if look.target else "")

    # -- the same in other ways

    def _other_ways(self, tests: Tests) -> None:
        known = self._known(tests)
        tests.honest += self._harmless(tests.honest)
        signs_of = lambda hole: {k for k, s in enumerate(hole.steps[:-1]) if self.learnt.login and not s.session and s.method == "POST" and same_page(s.path, self.learnt.login["path"]) and s.came_in}
        tests.honest += [{"steps": steps, "answers": [], "typed": "", "rightful": hole.name} for hole in tests.holes if hole.form != FORGED for steps in other_ways.rightful(hole.steps, known, signs_of(hole))]
        tests.honest += self._staff(tests, signs_of)
        visits, about_ = {f"honest/{k}": v["steps"] for k, v in enumerate(tests.honest)}, {}          # honest visitors first, see retest()
        for h, hole in enumerate(tests.holes):
            forgeries = [(f"forged with: {how}", [replace(hole.steps[0], forged=how)]) for how in FORGERIES if how != hole.steps[0].forged] if hole.form == FORGED else None
            for w, (how, steps) in enumerate(forgeries or other_ways.ways(hole.steps, known, signs_of(hole))):
                visits[f"{h}/{w}"], about_[f"{h}/{w}"] = steps, (hole, how)
        if not visits:
            return
        t = self.tester(visits, 3)
        for name, (hole, how) in about_.items():
            hole.ways.append(Way(how, visits[name], bool(t.harm(name))))
        for k, v in enumerate(tests.honest):
            v["answers"] = t.answers(f"honest/{k}")
        self.unlike = [(s.status, a["status"], _one_line(s)) for v in tests.honest if "typed" not in v for s, a in zip(v["steps"], v["answers"], strict=True) if s.status and s.status != a["status"]]
        #: whoever turns out to depend on others here (a page that shows how many they are) says nothing about a repair
        for k, v in enumerate(tests.honest):
            if not v.get("staff") and not v.get("office") and any(i in t.reads or i in t.changes for i in t.at[f"honest/{k}"]) or "typed" in v and v["answers"][-1]["status"] >= 400:
                v["not_compared"] = True                        # and still asked, for the sake of those that come after it
        while tests.honest and tests.honest[-1].get("not_compared"):
            tests.honest.pop()
        if tests.honest:
            again = self.tester({f"honest/{k}": v["steps"] for k, v in enumerate(tests.honest)}, 3, slowly=True)
            for k, v in enumerate(tests.honest):
                v["answers"] = [_steady(a, b) for a, b in zip(v["answers"], again.answers(f"honest/{k}"), strict=True)]
        kept = [v for v in tests.honest if not v.get("not_compared")]
        whole, typed, rightful = [v for v in kept if "typed" not in v], [v for v in kept if v.get("typed")], [v for v in kept if v.get("rightful")]
        self.say(f"{sum(len(h.ways) for h in tests.holes)} other ways to ask, of which {sum(w.worked for h in tests.holes for w in h.ways)} got something as well. "
                 f"{sum(len(v['steps']) for v in whole)} requests of {len(whole)} honest visits beside them, {len(self.unlike)} answered with another status than in the log, "
                 f"{len(typed)} times something harmless that looks like an attack, and {len(rightful)} times the request of an attack by the one it belongs to.")

    def _staff(self, tests: Tests, signs_of: Callable[[Hole], set[int]]) -> list[dict]:
        """The pages that show everybody's, opened by somebody who runs the site. What is asked for by its number or name has an owner, and the owner's turn is taken already (`rightful`). A list of
        everybody has none: it is for whoever runs the site, or for nobody. Asked about every hole, half of the right repairs of VAmPI led to a question (2027-01-01), and nobody reads those.
        Left out are commands, which nobody's work needs, and pages of which the settings say what everybody may see there."""
        if not (login := self.learnt.login):
            return []
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            who, runs = self.plan.tables[self.plan.identity], staff_in(conn, self.plan, self.rules["staff"])
            people = conn.execute(f"SELECT {_q(who.key)}, {_q(login['column'])} FROM {_q(who.name)} ORDER BY rowid").fetchall()
        names = [str(name) for key, name in people if key in runs and name]
        usual = next((s for v in tests.honest for s in v["steps"] if s.method == "POST" and same_page(s.path, login["path"])), None)
        if not names or len(runs) == len(people):
            return []
        out = []
        for hole in tests.holes:
            *before, s = hole.steps
            at = signs_of(hole)
            comes_in = before[max(at)] if at else usual
            field_ = next((p for p in other_ways.places(comes_in) if p.name == login["name"]), None) if comes_in else None
            if hole.form == FORGED or hole.for_all or not hole.does.startswith("reads") or self._look(s).target or field_ is None or any(kind_of(str(p.value)) in ("{sql}", "{quote}") for k, x in enumerate(hole.steps) if not x.session and k not in at for p in other_ways.places(x)):
                continue
            steps = [*(x for k, x in enumerate(before) if k not in at), replace(other_ways.put(comes_in, field_, names[0]), session=""), replace(s, signed=True, claims="", status=0)]
            out.append({"steps": steps, "answers": [], "typed": "", "staff": hole.name})
        return out

    def _harmless(self, honest: list[dict]) -> list[dict]:
        """A repair may forbid a sign or a word, and nobody has typed it that day. So it is typed into the fields in which honest visitors have written something."""
        out, seen = [], set()
        fields = [(s.method != "GET", v["steps"], n) for v in honest for n, s in enumerate(v["steps"])]
        for _, steps, n in sorted(fields, key=lambda x: x[0]):                       # searches first: they show most of what a repair refuses
            signs = [k for k, x in enumerate(steps[:n]) if self.learnt.login and x.method == "POST" and same_page(x.path, self.learnt.login["path"]) and x.came_in]
            before = [x for x in steps[:signs[-1] + 1] if x.method != "GET"] if signs else []          # they may have joined a moment ago
            for name, some in other_ways.harmless([*before, steps[n]]):
                field_ = self._look(steps[n]).form, name
                if field_ not in seen and len(seen) < FIELDS:
                    seen.add(field_)
                    out += [{"steps": x, "answers": [], "typed": f"{text} in the field {name}"} for text, x in some]
        return out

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
            owners, stands_for = twin._owners(conn, self.plan), twin.households(conn, self.plan)
            ranks = [c for c in who.columns if c.lower() in ("role", "admin", "is_admin", "is_staff", "status")]
            people = conn.execute(f"SELECT {_q(login['column'])}{''.join(', ' + _q(c) for c in ranks)} FROM {_q(who.name)} ORDER BY rowid").fetchall() if login else []
            often = Counter(row[1:] for row in people)
            for t in self.plan.tables.values():
                for c in _names_of(conn, t) if t.personal else ():
                    rows_of[t.name, c] = rows = [(str(v), owners.get(t.name, {}).get(r)) for r, v in conn.execute(f"SELECT rowid, {_q(c)} FROM {_q(t.name)}") if v not in (None, "")]
                    for v, _ in rows:
                        columns[v].append((t.name, c, rows))

        def others(s: Sent, value: str, most: int = 3) -> tuple[list[str], list[str]]:
            near = lambda t: max((_alike(t.lower(), part.lower()) for part in s.path.split("/") if part), default=0)
            there = max(columns.get(value, ()), key=lambda x: near(x[0]), default=None)
            if there is None:
                return ([str(int(value) + d) for d in (1, 2, -1)], []) if value.isdigit() and int(value) > 1 else ([], [])
            owner = next((o for v, o in there[2] if v == value), None)
            theirs = [v for v, o in there[2] if o != owner]
            ours = {stands_for.get(k, k) for k in self._mine}
            mine = [v for v, o in there[2] if o in self._mine or o in ours]
            return [v for v in theirs if v not in mine][:most], mine

        def owner(s: Sent, value: str, signed: Sent) -> Sent | None:
            """The sign-in of the one it belongs to."""
            near = lambda t: max((_alike(t.lower(), part.lower()) for part in s.path.split("/") if part), default=0)
            there = max(columns.get(value, ()), key=lambda x: near(x[0]), default=None)
            whose = next((o for v, o in there[2] if v == value), None) if there else None
            name, p = next((n for n, r in by_name.items() if r == whose), None), next((p for p in other_ways.places(signed) if p.name == login["name"]), None) if login else None
            return other_ways.put(signed, p, name) if whose is not None and name and p and whose not in self._mine else None
        by_name = {str(row[0]).lower(): r for row, r in zip(people, self._keys(), strict=True)} if login else {}
        self._mine = {by_name[n] for h in tests.holes for s in h.steps if login and same_page(s.path, login["path"]) for _, n in [("", self._name(s).lower())] if n in by_name}

        def signs_in(s: Sent) -> list[Sent]:
            """As somebody of the same rank. An administrator may do what the attacker might not, and that is no hole (memos 0.9.0, 2026-12-31)."""
            p = next((p for p in other_ways.places(s) if p.name == login["name"]), None)
            rank = {str(row[0]).lower(): row[1:] for row in people}
            mine = rank.get(self._name(s).lower(), often.most_common(1)[0][0] if often else ())
            return [other_ways.put(s, p, str(row[0])) for row in people if row[0] and row[1:] == mine and str(row[0]).lower() != self._name(s).lower()][:3] if p else []
        names = [str(row[0]) for row in sorted(people, key=lambda row: often[row[1:]]) if row[0]]
        return other_ways.Known(typed, names[:3], others, signs_in, owner)

    def _keys(self) -> list:
        who = self.plan.tables[self.plan.identity]
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            return [k for (k,) in conn.execute(f"SELECT {_q(who.key)} FROM {_q(who.name)} ORDER BY rowid")]

    def _name(self, s: Sent) -> str:
        return next((str(v) for n, v in twin._fields(s.body) if n == self.learnt.login["name"]), "") if s.body else ""

    # -- honest visitors

    def _honest(self, day: Tester, tests: Tests) -> None:
        """Of the visits that took nothing those that ask for the most different things."""
        self.came_from: list[list[int]] = []
        left = {v: at for v, at in day.at.items() if len(at) <= LONG and (v in self.not_hostile or not {*day.reads, *day.changes} & set(at))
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
            self.came_from.append(at)
            tests.honest.append({"steps": [replace(self.invented.honest(self._signed(day, i, True), self.taught), session="") for i in at], "answers": []} | ({"office": True} if v in self.not_hostile else {}))           # whose work it is to see others

    def _new_numbers(self, day: Tester, tests: Tests) -> None:
        """Whoever joined on that day got basket 15. In a test of their own, on a fresh database, they get basket 6, and 15 is nobody's: a right repair refuses it (Juice Shop, 2026-12-31)."""
        for _ in range(3):                                      # what was refused before may work now, and give a number itself
            asks = {f"honest/{k}": v["steps"] for k, v in enumerate(tests.honest) if self._has_other_numbers(day, self.came_from[k], v["steps"])}
            if not asks:
                return
            t = self.tester(asks, 3)
            if not any([self._as_called_here(day, self.came_from[int(visit.partition("/")[2])], steps, t, visit) for visit, steps in asks.items()]):
                return

    def _is_about(self, p: other_ways.Place, name: str, table: str) -> bool:
        """/rest/basket/15 is about a basket and /rest/products/15 is not. /o/r/15 does not say, and an address is about what was made a moment ago rather than about nothing."""
        said = _table_of(name, self.plan.tables)
        return said == table or said is None and p.where == "path"

    def _has_other_numbers(self, day: Tester, at: list[int], steps: list[Sent]) -> bool:
        made = [(n, table, str(row)) for n, i in enumerate(at) for table, row in day.new.get(i, ())]
        return any(any(n < m and row == str(p.value) and self._is_about(p, name, table) for n, table, row in made)
                   or str(p.value).isdigit() and (table := _table_of(name, self.plan.tables)) is not None and str(p.value) not in self._numbers(table) for m, s in enumerate(steps) for p, name in _named(s))

    def _as_called_here(self, day: Tester, at: list[int], steps: list[Sent], t: Tester, visit: str) -> bool:
        """The day has been replayed, so it is known which request gave which number, and the same request gives the other one here."""
        changed = False
        for n, i in enumerate(at):
            then, now = day.new.get(i, []), t.new.get(t.at[visit][n], [])
            if not then or [x for x, _ in then] != [x for x, _ in now]:
                continue
            for (table, old), (_, new) in zip(then, now, strict=True):
                for m in range(n + 1, len(steps)) if old != new else ():
                    for p, name in _named(steps[m]):
                        if str(p.value) == str(old) and self._is_about(p, name, table):
                            steps[m], changed = other_ways.put(steps[m], p, new if isinstance(p.value, int) else str(new)), True
            day.new[i] = now                                    # it is called so from now on
        return self._nobodys_numbers(steps, [x for n in range(len(at)) for x in t.new.get(t.at[visit][n], [])]) or changed

    def _numbers(self, table: str) -> set[str]:
        with contextlib.closing(sqlite3.connect(self.people)) as conn:
            return {str(k) for (k,) in conn.execute(f"SELECT {_q(self.plan.tables[table].key)} FROM {_q(table)}")}

    def _nobodys_numbers(self, steps: list[Sent], made: list[tuple[str, int]]) -> bool:
        """The day replayed gives some of them other numbers than the day itself (somebody's sign-in did not work again). But a number of a table that stands nowhere in it, in the visit of
        somebody who has just made one row there, can only be that one."""
        changed = False
        for table in {x for x, _ in made if x in self.plan.tables}:
            rows = [n for x, n in made if x == table]
            there = self._numbers(table) | {str(n) for n in rows}
            unknown = {str(p.value) for s in steps for p, name in _named(s) if str(p.value).isdigit() and _table_of(name, self.plan.tables) == table and str(p.value) not in there}
            if len(rows) == 1 and len(unknown) == 1:
                for m, s in enumerate(steps):
                    for p, name in _named(s):
                        if str(p.value) in unknown and _table_of(name, self.plan.tables) == table:
                            steps[m], changed = other_ways.put(steps[m], p, rows[0] if isinstance(p.value, int) else str(rows[0])), True
        return changed

    def _nobody_real(self, tests: Tests) -> None:
        for hole in list(tests.holes):
            if real := self.invented.named_in([*hole.steps, *(s for w in hole.ways for s in w.steps)]):
                tests.holes.remove(hole)
                tests.lost.append(f"{hole.form} ({len(real)} real values could not be taken out of it)")
        tests.honest = [v for v in tests.honest if not self.invented.named_in(v["steps"])]
        for steps in [*(h.steps for h in tests.holes), *(w.steps for h in tests.holes for w in h.ways), *(v["steps"] for v in tests.honest)]:
            steps[:] = [replace(s, at="", seed=0) for s in steps]


def _named(s: Sent) -> list[tuple[other_ways.Place, str]]:
    """Each value of a request with the word that says what it is: the name of its field, or the part of the address before it."""
    parts = s.path.split("/")
    return [(p, p.name or urllib.parse.unquote(parts[p.at[0] - 1] if p.at[0] else "")) for p in other_ways.places(s)]


def _table_of(name: str, tables: Iterable[str]) -> str | None:
    """Which table a word of a request is about: "BasketId" is about Baskets, and "BasketItems" about BasketItems."""
    word = re.sub(r"(?<=\w)_?id$", "", name, flags=re.I).lower()
    like = lambda t: max(_alike(w, word) for w in (t.lower(), *t.lower().split("_")))
    best = max(tables, key=lambda t: (like(t), -len(t)), default=None)
    return best if best is not None and like(best) >= 3 else None


def _names_of(conn: sqlite3.Connection, t) -> list[str]:
    """The columns by which one thing of this table may be asked for: its number, and any short text that no two of them share (the title of a book, on VAmPI)."""
    out = [c for c in dict.fromkeys([t.key, *(c for c, k in t.kinds.items() if k in ("username", "email", "key", "token"))]) if c in t.columns]
    for c in t.columns:
        if c not in out and t.kinds.get(c) not in ("password", "json", "card") and not re.search(r"(_at|At|date|time|_ts)$", c):
            many, unlike, long, text = conn.execute(f"SELECT count({_q(c)}), count(DISTINCT {_q(c)}), max(length({_q(c)})), sum(typeof({_q(c)}) = 'text') FROM {_q(t.name)}").fetchone()
            if many > 1 and many == unlike == text and long <= 60:
                out.append(c)
    return out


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
    hidden: dict[str, tuple[int, int]] = field(default_factory=dict)    # column -> so many values that everybody may see there are not shown any more, of so many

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
    words: list[str] = field(default_factory=list)              # harmless texts that look like an attack, and are answered differently
    typed: int = 0                                              # of so many
    denied: list[str] = field(default_factory=list)             # what the one it belongs to asks for or changes in the way of the attack, and is answered differently
    rightful: int = 0                                           # of so many
    once: int = 0                                               # answers that were different the first time and not the second
    asks: list[str] = field(default_factory=list)               # what whoever runs the site got before and does not get now: a question, no verdict
    staff: int = 0                                              # of so many

    @property
    def open(self) -> list[Result]:
        return [r for r in self.results if r.as_used or r.open]

    @property
    def passed(self) -> bool:
        return all(r.closed and not r.hidden for r in self.results) and not self.differ and not self.words and not self.denied

    def lines(self) -> list[str]:
        out = []
        for n, r in enumerate(self.results, 1):
            old = sum(w.worked for w in r.hole.ways)
            word = "STILL OPEN" if r.as_used else "NOT CLOSED" if r.open else "UNKNOWN" if r.unlike else "closed"
            out.append(f"{word:10}  {n}. {r.hole.name}  ({r.hole.does_it()}; {r.hole.used()}, {len(r.hole.steps)} request{'s' * (len(r.hole.steps) > 1)})")
            if r.as_used:
                out.append(f"            the request that was used still {r.as_used} what is others': {_one_line(r.hole.steps[-1])}")
                out += ["            They come in by another hole, a command where one signs in. Nobody who signs in as people do gets anything here."] if r.hole.through else []
            elif r.unlike:
                out.append(f"            {r.unlike}")
            else:
                out.append("            the request that was used gets nothing any more.")
            if r.open:
                out.append(f"            {len(r.open)} of {len(r.hole.ways)} other ways to ask get something, for example")
                out += [f"              {w.how}: {_one_line(w.steps[-1])}" for w, _ in sorted(r.open, key=lambda x: len(_one_line(x[0].steps[-1])))[:3]]
            elif not r.unlike:
                out.append(f"            nor does any of {len(r.hole.ways)} other ways to ask, of which {old} had worked before.")
            out += [f"            But everybody may see {column} there, as the settings say, and {gone} of {of} are not shown any more." for column, (gone, of) in r.hidden.items()]
        out += [f"NO TEST     {x}" for x in self.lost]
        out += ["", f"{self.asked - len(self.differ)} of {self.asked} requests of honest visitors are answered as before." + (" Not these:" if self.differ else "")]
        same = Counter(self.differ)                         # a new version says its number on a page that everybody opens: that is one line and not twenty
        out += [f"  {x}" + (f"  ({n} times)" if n > 1 else "") for x, n in list(same.items())[:20]] + ([f"  and {len(same) - 20} more"] if len(same) > 20 else [])
        out += [f"  ({self.once} were different the first time and not when they were asked again.)"] if self.once else []
        if self.rightful:
            out += [f"{self.rightful - len(self.denied)} of {self.rightful} times the one it belongs to may still do what the attacker did with it." + (" Not these:" if self.denied else "")]
            out += [f"  {x}" for x in self.denied[:10]]
        if self.asks:
            out += ["A QUESTION. This shows what belongs to everybody, and whoever runs the site is answered differently now. Is it their work? The log does not say:", *(f"  {x}" for x in self.asks[:10])]
        if self.typed:
            out += [f"{self.typed - len(self.words)} of {self.typed} harmless texts that look like an attack are answered as before." + (" Not these:" if self.words else "")]
            out += [f"  {x}" for x in self.words[:10]] + ([f"  and {len(self.words) - 10} more"] if len(self.words) > 10 else [])
        return out


def _one_line(s: Sent) -> str:
    return re.sub(r"\s+", " ", f"{s.method} {s.path}{'?' + s.query if s.query else ''}{' ' + s.body if s.body else ''}")[:220]


def _steady(a: dict, b: dict) -> dict:
    """What the same version answers each time. memos sorts by the second in which something was written, and one list in twenty cases came out in another order for it (2026-12-31).
    Asked twice in the same way it came back in the next run but one (2027-01-01), so `b` is asked slowly."""
    if a["status"] != b["status"]:
        return a | {"by_chance": True}
    if a.get("does") != b.get("does"):
        a = a | {"does": None}
    changing = {re.sub(r"\[\d+\]", "[]", at) for at in {*a["says"], *b["says"]} if a["says"].get(at) != b["says"].get(at)}
    return a | {"drawn": sorted({*a["drawn"], *b["drawn"], *changing})}


def _differing(tests: Tests, t: Tester) -> dict[tuple[int, int], str]:
    """(honest visit, its request) -> what is different about the answer."""
    out = {}
    for k, v in enumerate(tests.honest):
        if v.get("not_compared"):
            continue
        for n, (s, old, new) in enumerate(zip(v["steps"], v["answers"], t.answers(f"honest/{k}"), strict=True)):
            if old.get("by_chance") or "typed" in v and n < len(v["steps"]) - 1:
                continue
            drawn = {*old["drawn"], *new["drawn"]}
            there = lambda x, drawn=drawn: {at: d for at, d in x["says"].items() if re.sub(r"\[\d+\]", "[]", at) not in drawn}
            a, b = there(old), there(new)
            did, does = old.get("does"), new.get("does")
            if old["status"] == new["status"] and ("*" in drawn or a == b):
                if did is None or does is None or did == does:
                    continue
                out[k, n] = f"{_one_line(s)}: answered the same, and in the database it did \"{', '.join(did) or 'nothing'}\" before and does \"{', '.join(does) or 'nothing'}\" now"[:400]
                continue
            what = f"{old['status']} before, {new['status']} now" if old["status"] != new["status"] else f"{sum(a.get(x) != b.get(x) for x in {*a, *b})} of {max(len(a), len(b))} values are different"
            out[k, n] = f"{_one_line(s)}: {what}"
    return out


def retest(folder: Path, site: Site, *, seed: int | None = None, only: Callable[[Hole], bool] = lambda _: True) -> Report:
    """The same requests on copies of another version of the application."""
    began, tests, learnt = time.monotonic(), Tests.load(folder), Learnt.load(folder / "learnt.json")
    holes = [h for h in tests.holes if only(h)]
    #: Honest visitors first, as when the tests were made: an application may remember something outside of its database (the translation files that Juice Shop writes while it runs, 2026-12-31).
    honest = {f"honest/{k}": v["steps"] for k, v in enumerate(tests.honest)}
    visits = honest | {f"{h}/used": hole.steps for h, hole in enumerate(holes)} | {f"{h}/{w}": way.steps for h, hole in enumerate(holes) for w, way in enumerate(hole.ways)}

    def ask(visits: dict[str, list[Sent]], slowly: bool = False) -> Tester:
        t = Tester(replace(site, database=str(folder / "people.sqlite")), learnt, _as_visits(visits), seed=tests.seed + 3 if seed is None else seed, settings=tests.settings, may=tests.may, staff=tests.staff, slowly=slowly)
        if visits:
            t.judge()
        return t
    t = ask(visits)
    results = []
    for h, hole in enumerate(holes):
        used, unlike = t.harm(f"{h}/used"), ""
        if not used and (k := next((k for k, i in enumerate(t.at[f"{h}/used"][:-1]) if (t.first[i][0] < 400) != (hole.status[k] < 400)), None)) is not None:
            unlike = f"its request {k + 1} was answered with {hole.status[k]} and is answered with {t.first[t.at[f'{h}/used'][k]][0]} now: {_one_line(hole.steps[k])}"
        results.append(Result(hole, used, [(w, does) for n, w in enumerate(hole.ways) if (does := t.harm(f"{h}/{n}"))], unlike))
        if hole.for_all:
            there = t.for_all(f"{h}/used")
            results[-1].hidden = {c: (len(gone), len(x)) for c, x in hole.for_all.items() if (gone := {*x} - {*there.get(c, ())})}
    differs = _differing(tests, t)
    once = len(differs)
    if differs:                                                 # by chance, or always? Slowly this time: if the tests hold the order of notes written in different seconds, that is the order now
        again = _differing(tests, ask(honest, slowly=True))
        differs = {k: v for k, v in differs.items() if k in again}
    kind = ["staff" if v.get("staff") else "rightful" if v.get("rightful") else "typed" if "typed" in v else "honest" for v in tests.honest]
    many = Counter(k for k, v in zip(kind, tests.honest, strict=True) if not v.get("not_compared"))
    asked = sum(len(v["steps"]) for v in tests.honest if "typed" not in v and not v.get("not_compared"))
    differ, words, denied, asks = ([v for (k, _), v in differs.items() if kind[k] == x] for x in ("honest", "typed", "rightful", "staff"))
    return Report(results, asked, differ, t.copies, time.monotonic() - began, tests.lost, words, many["typed"], denied, many["rightful"], once - len(differs), asks, many["staff"])
