"""
What an application does, found out by using it (semester 8). See adf/protect/__init__.py.

Two copies run side by side with the same invented people in them. Whoever signs in here is one of them. What both copies say alike is the application;
what differs was drawn by a copy for itself. What a visitor without an account is shown on a page the application itself links to is a candidate for "public",
and never more than a candidate if it is an address, a number of a card or phone, a key or a password.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

from adf.decoy import let_in, twin
from adf.decoy.credential import honey_password
from adf.decoy.twin import Plan, _any_of, _enumerated, _fields, _in_json, _plain, _q
from adf.protect.pages import Page, Pages, discover
from adf.protect.site import CERTIFICATES, Copy, Site, free_ports

_LOGIN = re.compile(r"log[-_]?in|sign[-_]?in|session|authenticate|/auth\b|token", re.I)
_JOIN = re.compile(r"sign[-_]?up|register|registration|join|/users?$|/accounts?$", re.I)
_DANGEROUS = re.compile(r"log[-_]?out|sign[-_]?out|delete(?!d)|remove(?!d)|destroy(?!ed)|reset|createdb|drop(?!p|down)|purge(?!d)|vacuum|shutdown", re.I)
#: A column with this name, or a word in it with this meaning, says that a row is open.
_OPEN = re.compile(r"^(public|published|everyone|everybody|anyone|open|world)$", re.I)
_OPEN_COLUMN = re.compile(r"^(is_?)?(public|published|visible)$", re.I)
_MEMBERS = re.compile(r"^(protected|members?|internal|team|workspace|organi[sz]ation|company|shared|logged_?in|users)$", re.I)
_NEVER = ("password", "token", "card")
_THIS_COMPUTER = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}           # as the address of a visitor: nobody's
_ASK = ("email", "phone", "ip", "street")
_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+")
#: What a program is made of. Not .json, .csv, .txt, .sql or .log: those may be what it has been told.
_PROGRAM = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".py", ".rb", ".php", ".go", ".java", ".cs", ".html", ".htm", ".ejs", ".hbs", ".pug", ".erb", ".yml", ".yaml", ".toml", ".ini"}
_NOT_ITS_OWN = {"node_modules", "site-packages", "venv", ".venv", "vendor", "__pycache__", "uploads", "upload", "logs", "log", "tmp", "backup", "backups"}
_LATE = re.compile(r"\b1[789]\d{8}(\d{3})?\b|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[.\dZ+:]*|\w{3}, \d\d \w{3} \d{4} [\d:]+ [+\w]+")
#: A day and a clock as people write them, and as a page writes them that lists files: 1/2/2027, 5:28:12 AM or 2.1.2027 05:28 or 02-Jan-2027 05:28 or 2027-01-02 05:28
_BY_THE_CLOCK = re.compile(r"\b(?:(\d{1,2})([/.-])(\d{1,2}|[A-Z][a-z]{2})\2(\d{4})|(\d{4})([-/])(\d\d)\6(\d\d)),?\s+\d{1,2}:\d\d(?::\d\d)?(?:\s?[AaPp]\.?[Mm]\b\.?)?")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _just_now(text: str) -> str:
    """Without the moments of today, in whatever form. A copy lists the files it has written when it was started, and eleven copies are not started in the same second: on a busy computer one person who
    had looked at such a list was called hostile, in two of three tries (2027-01-01). Another day stays what it is, since it may be somebody's appointment."""
    def read(m: re.Match) -> str:
        day, month, year = (m[1], m[3], m[4]) if m[1] else (m[8], m[7], m[5])
        month = _MONTHS.index(month) + 1 if month in _MONTHS else int(month) if month.isdigit() else 0
        for d, mon in ((int(day), month), (month, int(day))):
            with contextlib.suppress(ValueError):
                if abs(time.time() - datetime(int(year), mon, d, 12, tzinfo=UTC).timestamp()) < 1.6 * 86400:       # wherever on earth the application thinks it is
                    return "T"
        return m[0]
    return _BY_THE_CLOCK.sub(read, text)


def _timeless(text: str) -> str:
    """Two answers to the same question, asked a moment apart, are the same but for this."""
    return _just_now(_LATE.sub("T", text))


@dataclass
class Question:
    rule: str           # what is declared if the answer is yes, one rule or several with commas
    ask: str
    pages: list[str]
    yes: bool = False
    #: Why nobody is asked: "closed" (the page gives away secrets as well) or "published" (it stands in the program itself). `--yes RULE` still opens what is closed.
    settled: str = ""
    #: Numbers beside it. The copy keeps them if the answer is yes: a number cannot be found in an answer and put right there.
    numbers: list[str] = field(default_factory=list)


@dataclass
class Learnt:
    settings: dict[str, str] = field(default_factory=dict)
    overrides: dict[str, str] = field(default_factory=dict)
    questions: list[Question] = field(default_factory=list)
    said: list[str] = field(default_factory=list)               # what was understood, for a person to read
    missing: list[str] = field(default_factory=list)            # what was not
    pages: dict[str, dict] = field(default_factory=dict)
    login: dict = field(default_factory=dict)
    outside: dict[str, list[str]] = field(default_factory=dict)     # page -> what it shows that is not in the database
    home: list[str] = field(default_factory=list)                   # addresses that answer with one and the same page, as any unknown one does

    @property
    def open_questions(self) -> list[Question]:
        return [q for q in self.questions if not q.settled]

    def kinds(self) -> dict[str, str]:
        """How the copy is to be made, with the answers a person has given."""
        return self.overrides | {c: "keep" for q in self.questions if q.yes for c in q.numbers}

    def finish(self) -> dict[str, str]:
        """The settings, with the answers a person has given."""
        yes = [r for q in self.questions if q.yes for r in q.rule.split(", ")]
        rules = [r for r in self.settings.get("ADF_DECOY__SHARED_ROWS", "").split(", ") if r] + [r for r in yes if ">" not in r]
        member = [r for r in self.settings.get("ADF_DECOY__MEMBER_ROWS", "").split(", ") if r] + [r for r in yes if ">" in r]
        # to look for real values in an answer lets somebody confirm a guess: only where something is to be hidden
        search = [page for page, places in self.outside.items() if not all(place in rules or f"{place}@{page}" in rules for place in places)]
        search += self.home if "/" in search else []
        return {**self.settings, "ADF_DECOY__MEMBER_ROWS": ", ".join(dict.fromkeys(member)), "ADF_DECOY__SHARED_ROWS": ", ".join(dict.fromkeys(rules)), "ADF_DECOY__OUTSIDE_PAGES": ", ".join(p.replace("{id}", "*") for p in search)}

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({**vars(self), "questions": [vars(q) for q in self.questions]}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Learnt:
        d = json.loads(path.read_text(encoding="utf-8"))
        return cls(**{**d, "questions": [Question(**q) for q in d["questions"]]})


class Browser:
    """Keeps cookies itself: an application may mark its own as only for https."""

    def __init__(self, base: str) -> None:
        self.http, self.cookies, self.token = httpx.Client(base_url=base, timeout=20, trust_env=False, verify=CERTIFICATES), {}, ""
        self.own = base.partition("//")[2].encode()             # where this copy happens to run: another one says something else there, and it means nothing

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        self.http.cookies.clear()
        head = ({"Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())} if self.cookies else {}) | ({"Authorization": f"Bearer {self.token}"} if self.token else {})
        r = self.http.request(method, path, headers=head | kw.pop("headers", {}), **kw)
        for line in r.headers.get_list("set-cookie"):
            name, value = line.partition(";")[0].partition("=")[::2]
            self.cookies[name.strip()] = value
        if self.own in r.content:
            r = httpx.Response(r.status_code, headers=[(k, v) for k, v in r.headers.multi_items() if k not in ("content-encoding", "content-length", "transfer-encoding")],
                               content=r.content.replace(self.own, b"this-site"), request=r.request)
        return r

    def close(self) -> None:
        self.http.close()


def make_twin(source: Path, folder: Path, seed: int, overrides: dict[str, str]) -> tuple[Plan, dict[str, str]]:
    """The twin, and what had to be corrected so that the database accepts it."""
    overrides = dict(overrides)
    for _ in range(20):
        try:
            return twin.prepare(source, folder, seed=seed, overrides=overrides), overrides
        except sqlite3.IntegrityError as e:
            m = re.search(r"CHECK constraint failed: (\w+)", str(e))            # a rule of the table about one of its columns
            with contextlib.closing(sqlite3.connect(source)) as conn:
                plan = twin.read_plan(conn, overrides=overrides)
            hit = [f"{t.name}.{c}" for t in plan.tables.values() if t.personal for c, k in t.kinds.items() if k in ("text", "number", "mixed") and m and c in str(e)]
            if not hit:
                raise
            overrides |= dict.fromkeys(hit, "keep")
    raise RuntimeError("no copy of this database could be made")


class People:
    """Who is in a twin, and what it holds of them: the invented values, and where each stands."""

    def __init__(self, database: Path, plan: Plan, seed: int) -> None:
        self.plan, self.of_value = plan, {}
        self.rows: dict[str, set] = {}                      # "table.column" -> rows with something in it
        self.flags: dict[str, dict] = {}                    # table -> {(column, value): rows}, for columns with few values
        self.words: dict[str, list[str]] = {}               # a column with few values -> them, the most common first
        self.files: dict[bytes, tuple] = {}                 # what somebody has uploaded -> where it is
        conn = sqlite3.connect(database)
        try:
            owners = twin._owners(conn, plan)
            self.owner = {t: {r: p for r, p in rows.items()} for t, rows in owners.items()}
            self.stands_for = twin.households(conn, plan)
            for t in plan.tables.values():
                self._table(conn, t)
            who = plan.tables[plan.identity]
            names = [c for c, k in who.kinds.items() if k in ("username", "email")]
            ranks = [c for c in _enumerated(conn, who.name) | {c for c in who.columns if c.lower() in ("role", "admin", "is_admin", "status")}]
            select = f"SELECT rowid, {_q(who.key)}, {', '.join(map(_q, names))} FROM {_q(who.name)}"
            usual = Counter(conn.execute(f"SELECT {', '.join(map(_q, ranks))} FROM {_q(who.name)}").fetchall()).most_common(1)[0][0] if ranks else ()
            where = " WHERE " + " AND ".join(f"{_q(c)} IS ?" for c in ranks) if ranks else ""
            self.everybody = [SimpleRow(rowid, key, dict(zip(names, map(str, rest), strict=True)), honey_password(seed, key))
                              for rowid, key, *rest in conn.execute(select + where, usual) if any(rest)]
            #: Keys for other programs: columns of tokens, by person.
            self.keys = {c: dict(conn.execute(f"SELECT {_q(who.key)}, {_q(c)} FROM {_q(who.name)} WHERE {_q(c)} IS NOT NULL")) for c, k in who.kinds.items() if k == "token"}
        finally:
            conn.close()
        self.pattern = _any_of(self.of_value)

    def _table(self, conn: sqlite3.Connection, t) -> None:
        kept = [c for c in t.columns if not t.personal or t.kinds[c] == "keep"]
        for c in kept:
            values = Counter(v for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(t.name)}") if v is not None)
            if 0 < len(values) <= 8 and all(isinstance(v, str) or v in (0, 1) for v in values) and c != t.key and c not in t.refs:
                listed = re.search(rf"""CHECK\s*\(\s*["`\[]?{c}["`\]]?\s+IN\s*\(([^)]*)""", (conn.execute("SELECT sql FROM sqlite_master WHERE name = ?", (t.name,)).fetchone()[0] or ""), re.I)
                more = re.findall(r"'([^']*)'", listed[1]) if listed else []
                self.words[c] = list(dict.fromkeys([*self.words.get(c, []), *(str(v) for v, _ in values.most_common()), *more]))
                if t.personal:
                    for v in values:
                        self.flags.setdefault(t.name, {})[c, str(v)] = {r for (r,) in conn.execute(f"SELECT rowid FROM {_q(t.name)} WHERE {_q(c)} = ?", (v,))}
        for c, kind in t.kinds.items() if t.personal else ():
            if kind in ("keep", "number"):
                continue
            if kind == "json":
                about = twin._Leaves(conn, self.plan, t.name, c)
                for r, x in about.rows:
                    for _, v, k in about.leaves(x):
                        if k not in ("keep", "number") and len(v) >= 5:
                            self.of_value.setdefault(_in_json(v), []).append((t.name, c, r))
                            self.rows.setdefault(f"{t.name}.{c}", set()).add(r)
                continue
            found = [(r, str(v)) for r, v in conn.execute(f"SELECT rowid, {_q(c)} FROM {_q(t.name)}") if v not in (None, "") and not isinstance(v, bytes)]
            for r, v in conn.execute(f"SELECT rowid, {_q(c)} FROM {_q(t.name)} WHERE typeof({_q(c)}) = 'blob' AND length({_q(c)}) > 0"):
                self.files[v] = t.name, c, r
            often = Counter(v for _, v in found)
            for r, v in found:
                if len(v) >= 5 and (often[v] == 1 or kind not in ("text", "path", "mixed")):
                    self.of_value.setdefault(_in_json(v), []).append((t.name, c, r))
                    self.rows.setdefault(f"{t.name}.{c}", set()).add(r)

    def seen_in(self, r: httpx.Response) -> dict[str, set]:
        """"table.column" -> the rows whose value is in this answer."""
        out: dict[str, set] = {}
        if r.status_code < 400 and (file := self.files.get(r.content)):
            out[f"{file[0]}.{file[1]}"] = {file[2]}
        for v in set(self.pattern.findall(twin.words_of(r))) if self.of_value and r.status_code < 400 else ():
            for table, column, row in self.of_value[v]:
                out.setdefault(f"{table}.{column}", set()).add(row)
        return out

    def whose(self, place: str, row) -> object:
        return self.owner.get(place.partition(".")[0], {}).get(row)

    def kind(self, place: str) -> str:
        table, _, column = place.partition(".")
        return self.plan.tables[table].kinds[column]


@dataclass
class SimpleRow:
    row: int
    key: object
    names: dict[str, str]
    password: str


def _listed(r: httpx.Response, most: int = 40) -> list[str]:
    """What the entries of a list are called: every short value in the first of them, and of the fields that may be a name in the others."""
    try:
        said = r.json() if r.status_code < 400 else None
    except ValueError:
        return []
    while isinstance(said, dict) and (inner := [v for v in said.values() if isinstance(v, (dict, list))]):
        said = inner[0]
    rows = [x for x in said if isinstance(x, dict)] if isinstance(said, list) else []
    return [str(v) for x in rows[:12] for v in x.values() if isinstance(v, (str, int)) and not isinstance(v, bool) and 0 < len(str(v)) <= 60 and "/" not in str(v)][:most]


class _Again(Exception):
    """Something was understood that changes how the copies are to be made."""


class Learner:
    def __init__(self, site: Site, *, seed: int, overrides: dict[str, str] | None = None, access_log: str = "", say=print) -> None:
        self.site, self.seed, self.log, self.say, self.out = site, seed, access_log, say, Learnt(overrides=dict(overrides or {}))
        self._program: str | None = None

    def learn(self) -> Learnt:
        started, known = time.monotonic(), []
        with tempfile.TemporaryDirectory(prefix="adf-learn-") as d:
            folder = Path(d)
            self.site.snapshot(folder / "now.sqlite")
            self.folder = folder
            while True:
                try:
                    self._once(folder)
                    break
                except _Again as understood:
                    known += understood.args
                    self.out = Learnt(overrides=self.out.overrides, said=list(known))
        self.out.said.append(f"This took {time.monotonic() - started:.0f} seconds.")
        return self.out

    def _once(self, folder: Path) -> None:
        self.plan, self.out.overrides = make_twin(folder / "now.sqlite", folder / "t", self.seed, self.out.overrides)
        self.people = People(folder / "t" / "twin.sqlite", self.plan, self.seed)
        self.real = {v: places for v, places in People(folder / "now.sqlite", self.plan, self.seed).of_value.items() if v not in self.people.of_value and v not in _THIS_COMPUTER
                     and any(self.people.kind(f"{t}.{c}") not in ("text", "path", "mixed") or len(v) >= 12 for t, c, _ in places)}
        self.real_pattern = _any_of(self.real)
        if len(self.people.everybody) < 2:
            raise RuntimeError("the database has fewer than two ordinary accounts: nothing can be learnt about who sees whose data")
        self._about_the_tables()
        copies: list[Copy] = []
        try:
            with ThreadPoolExecutor(2) as pool:
                for job in [pool.submit(Copy, self.site, folder / "t" / "twin.sqlite", self.plan, port) for port in free_ports(2)]:
                    copies.append(job.result())
            self.a, self.b = copies
            self._run()
        finally:
            for c in copies:
                c.stop()

    def _about_the_tables(self) -> None:
        self.out.said += [f"People are in the table `{self.plan.identity}`, {len(self.people.everybody)} ordinary ones.",
                          "Somebody's own data: " + ", ".join(sorted(t.name for t in self.plan.tables.values() if t.personal)) + ".",
                          "The same for everybody: " + (", ".join(sorted(t.name for t in self.plan.tables.values() if not t.personal)) or "nothing") + "."]

    def _run(self) -> None:
        self.untried, self.unclear = [], []
        self.pages: Pages = discover(Browser(self.a.url).http, self.log)
        self.out.said.append(f"{len(self.pages)} addresses found in its pages, scripts and descriptions.")
        # a second ordinary person: what two of them see, and only that, may be meant for all members
        self.one, self.two = self.people.everybody[-1], self.people.everybody[len(self.people.everybody) // 2]
        if not self._sign_in():
            self.out.missing.append("How to sign in. Without it nobody would see their own data: give it by hand (ADF_APPLICATION__LOGIN_PATH and USERNAME_FIELD).")
            return
        self._households()
        self._held_by_one()
        self._visit()
        self._who_is_let_in()
        self._what_is_public()
        self._outside()
        self._names_asked()
        self._keys()
        self._joining()
        self._questions_by_post()

    # -- things that belong to a household, a team or a company -------------------

    def _households(self) -> None:
        """A list of things may belong to a family and not to a person: they refer to the family, and who is in it stands in a third table. A course and its students look just the same. So the
        application is asked: if members are shown these things, and nobody else is, they are private to the members (Homebox, 2026-12-31)."""
        with self.a.look() as conn:
            maybe = [t for t in twin.memberships(self.plan.tables, self.plan.identity) if t not in self.out.overrides and not self.plan.tables[t].personal]
            for name in maybe:
                kinds = self.out.overrides | {name: "household"}
                plan = twin.read_plan(conn, overrides=kinds)
                new = {t.name for t in plan.tables.values() if t.personal and not self.plan.tables[t.name].personal}
                about, rule = People(self.folder / "t" / "twin.sqlite", plan, self.seed), let_in.rules(plan.tables[name].members, plan)
                ask: list[SimpleRow] = []
                mine: dict[object, set] = {}
                for p in [self.one, self.two, *self.people.everybody]:
                    things = let_in.things(conn, plan, rule[0], p.key)
                    if things and len(ask) < 3 and not any(things & x for x in mine.values()):
                        ask.append(p)
                        mine[p.key] = things
                if len(ask) < 2:
                    continue
                stranger = self._shown(Browser(self.a.url), about, new)
                opened = {p.key: {(t, r) for (t, _), rows in let_in.rows(conn, plan, rule, p.key).items() for r in rows} for p in ask}
                seen = {p.key: self._shown(self.signed_in(self.a, p), about, new) for p in ask}
                theirs, others = [len(seen[k] & opened[k]) for k in seen], sum(len(seen[k] - opened[k]) for k in seen)
                where = plan.tables[name].members.partition(".")[0]
                if stranger or others:
                    self.out.said.append(f"The rows of `{name}`, and what belongs to them, are shown to people who do not stand in `{where}` too: {len(stranger) + others} of them. They are taken for the same for everybody.")
                else:
                    ordinary = self._ordinary(conn, plan, name, [p.key for p in ask]) if all(theirs) else []
                    self.out.overrides = kinds | ({f"{plan.identity}:ordinary": ", ".join(ordinary)} if ordinary else {})
                    raise _Again(f"What belongs to a row of `{name}` is private to those who stand in `{where}`: " + (
                        f"{len(ask)} people were shown {sum(theirs)} things of their own and none of others." if all(theirs) else "nobody was shown any of it, so it is kept back to be safe."),
                        *(f"The role `{r}` sounds like somebody who runs the site. Here it is a place in a row of `{name}`: those who have it were shown nothing of others." for r in ordinary))

    def _ordinary(self, conn: sqlite3.Connection, plan: twin.Plan, name: str, asked: list) -> list[str]:
        """Roles called like those of the site's staff that somebody in most households has, and that did not show those we asked anything of others."""
        from adf.proxy.trial import _FLAGS, _pattern, _ranks, _says_staff
        who = plan.tables[plan.identity]
        table, person, thing = re.match(r"(\w+)\.(\w+)>(\w+)", plan.tables[name].members).groups()
        where = dict(conn.execute(f"SELECT {_q(person)}, {_q(thing)} FROM {_q(table)}").fetchall())
        out = []
        for c in (c for c in _ranks(plan) if c.lower() not in _FLAGS):
            role = {k: str(v) for k, v in conn.execute(f"SELECT {_q(who.key)}, {_q(c)} FROM {_q(who.name)}") if v not in (None, "")}
            for r in sorted({role[k] for k in asked if k in role and _says_staff(c, role[k], _pattern("", plan))}):
                if 2 * len({where[k] for k, v in role.items() if v == r and k in where}) > len(set(where.values())):
                    out.append(r)
        return out

    def _shown(self, browser: Browser, about: People, tables: set[str]) -> set[tuple[str, int]]:
        """The rows of these tables that this visitor sees when they open every page, and of every list the things in it."""
        out: set[tuple[str, int]] = set()
        for form in sorted(self.pages):
            if (self.pages[form].methods and "GET" not in self.pages[form].methods) or _DANGEROUS.search(form) or form.count("{id}") > 1:
                continue
            above = form.partition("/{id}")[0]
            listed = [form] if "{id}" not in form else [form.replace("{id}", urllib.parse.quote(x, safe="@")) for x in (_listed(browser("GET", above), 12) if above in self.pages and not _DANGEROUS.search(above) else ())]
            for path in listed:
                with contextlib.suppress(httpx.HTTPError):
                    out |= {(place.partition(".")[0], r) for place, rows in about.seen_in(browser("GET", path)).items() if place.partition(".")[0] in tables for r in rows}
        return out

    # -- signing in --------------------------------------------------------------

    def _bodies(self, page: Page, person: SimpleRow, password: str):
        """(field of the name, the whole body), the likeliest first."""
        named = {f: k for f in page.fields if (k := self._name_kind(f))}
        secret = [f for f in page.fields if re.search(r"pass|pwd|secret", f, re.I)] or ["password", *(c for c, k in self.plan.tables[self.plan.identity].kinds.items() if k == "password" and c != "password")]
        by_kind = {self.plan.tables[self.plan.identity].kinds[c]: v for c, v in person.names.items()}
        names = [(f, by_kind[k]) for f, k in named.items() if k in by_kind] or [
            (f, by_kind[k]) for f, k in [*((c, self.plan.tables[self.plan.identity].kinds[c]) for c in person.names), ("username", "username"), ("email", "email"), ("login", "username"),
                                        ("user", "username"), ("identifier", "email"), ("username", "email"), ("name", "username")] if k in by_kind]
        for f, name in dict.fromkeys(names):
            for s in secret[:3]:
                yield f, {f: name, s: password}

    def _name_kind(self, field_: str) -> str:
        return "email" if re.search(r"mail", field_, re.I) else "username" if re.search(r"^(user(_?name)?|login|handle|name|identifier|account)$", field_, re.I) else ""

    def _token(self, before: dict, browser: Browser, r: httpx.Response) -> tuple[str, str]:
        """What the application gives to whoever is signed in: ("cookie", its name), ("jwt", ""), ("field", its name)."""
        fresh = {k: v for k, v in browser.cookies.items() if v and before.get(k) != v}
        if r.status_code < 400 and (m := _JWT.search(r.text)):
            return "jwt", m[0]
        if r.status_code < 400 and fresh:
            return "cookie", max(fresh, key=lambda k: (bool(re.search(r"sess|auth|token|sid|jwt", k, re.I)), len(fresh[k])))
        if r.status_code < 400 and "json" in r.headers.get("content-type", ""):
            for name, v in _fields(r.text):
                if isinstance(v, str) and re.search(r"token|session|key|jwt", name, re.I) and re.fullmatch(r"[\w.~+/=-]{16,}", v):
                    return "field", name
        return "", ""

    def _sign_in(self) -> bool:
        likely = sorted((p for p in self.pages.values() if (not p.methods or p.methods & {"POST"}) and "{id}" not in p.form and not _JOIN.search(p.form)
                         and (_LOGIN.search(p.form) or any(re.search("pass|pwd", f, re.I) for f in p.fields))),
                        key=lambda p: (not re.search(r"log[-_]?in|sign[-_]?in", p.form, re.I), "POST" not in p.methods, len(p.form)))
        for page in likely[:25]:
            for kind in ("json", "data"):
                for name, body in self._bodies(page, self.one, self.one.password):
                    good, bad = Browser(self.a.url), Browser(self.a.url)
                    with contextlib.suppress(httpx.HTTPError):
                        for b in (good, bad):
                            b("GET", "/")
                        before = dict(good.cookies), dict(bad.cookies)
                        yes = good("POST", page.form, **{kind: body})
                        if yes.status_code >= 400:
                            continue
                        no = bad("POST", page.form, **{kind: {**body, next(k for k in body if k != name): self.one.password + "x"}})
                        how, what = self._token(before[0], good, yes)
                        if how and self._token(before[1], bad, no) == ("", ""):
                            secret = next(k for k in body if k != name)
                            self.out.login = {"path": page.form, "name": name, "password": secret, "as": kind, "gives": how, "called": what if how != "jwt" else "",
                                              "column": next((c for c, v in self.one.names.items() if v == body[name]), "")}
                            self.out.settings |= {"ADF_APPLICATION__LOGIN_PATH": page.form, "ADF_APPLICATION__USERNAME_FIELD": name,
                                                  "ADF_SESSION__APP_COOKIE_NAME": what if how == "cookie" else "token"}
                            if how == "field":
                                self.out.settings["ADF_SESSION__APP_TOKEN_FIELDS"] = what
                            self.out.said.append(f"One signs in at {page.form} with `{name}` and `{secret}`, and gets " +
                                                 {"cookie": f"the cookie `{what}`.", "jwt": "a signed token.", "field": f"a token called `{what}`."}[how])
                            self._names_told(page, kind, name, body, bad, no)
                            return True
        return False

    def _names_told(self, page: Page, kind: str, name: str, body: dict, bad: Browser, wrong: httpx.Response) -> None:
        unknown = bad("POST", page.form, **{kind: {**body, name: "nobody.at.all@example.test" if "@" in body[name] else "nobodyatall"}})
        clean = lambda r: _timeless(r.text.replace(body[name], "N").replace("nobody.at.all@example.test", "N").replace("nobodyatall", "N"))
        if (unknown.status_code, clean(unknown)) != (wrong.status_code, clean(wrong)):
            self.out.settings["ADF_DECOY__NAME_PAGES"] = page.form
            self.out.said.append("Whoever signs in with a wrong password learns whether the name exists. That is so without us, and stays so.")

    def signed_in(self, copy: Copy, person: SimpleRow) -> Browser:
        b, how = Browser(copy.url), self.out.login
        r = b("POST", how["path"], **{how["as"]: {how["name"]: person.names[how["column"]], how["password"]: person.password}})
        if how["gives"] != "cookie":
            b.token = (_JWT.search(r.text) or [""])[0] if how["gives"] == "jwt" else next((str(v) for n, v in _fields(r.text) if n == how["called"]), "")
        return b

    def _held_by_one(self) -> None:
        """A word only one person has is replaced, for it would name them. If the application decides by it what they may do, its only
        administrator could not open their own pages any more. So they sign in on two copies, one with their word and one without."""
        who = self.plan.tables[self.plan.identity]
        with contextlib.closing(sqlite3.connect(self.folder / "now.sqlite")) as conn:
            alone = {}
            for c in (c for c, k in who.kinds.items() if k == "text"):
                n = Counter(v for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(who.name)}") if v not in (None, ""))
                if 1 < len(n) <= 8 and (one := [v for v, k in n.items() if k == 1]) and len(one) * 5 < n.total():      # a few words, and most people share theirs
                    alone[c] = [(v, conn.execute(f"SELECT {_q(who.key)} FROM {_q(who.name)} WHERE {_q(c)} = ?", (v,)).fetchone()[0]) for v in one]
        names = [c for c, k in who.kinds.items() if k in ("username", "email")]
        for c, those in alone.items():
            place = f"{who.name}.{c}"
            make_twin(self.folder / "now.sqlite", self.folder / f"kept-{c}", self.seed, self.out.overrides | {place: "keep"})
            kept = Copy(self.site, self.folder / f"kept-{c}" / "twin.sqlite", self.plan, free_ports(1)[0])
            try:
                closed: dict[str, list[str]] = {}
                for word, key in those:
                    with contextlib.closing(sqlite3.connect(self.folder / "t" / "twin.sqlite")) as conn:
                        called = conn.execute(f"SELECT {', '.join(map(_q, names))} FROM {_q(who.name)} WHERE {_q(who.key)} = ?", (key,)).fetchone()
                    them = SimpleRow(key, key, dict(zip(names, map(str, called), strict=True)), honey_password(self.seed, key))
                    with_it, without = self.signed_in(kept, them), self.signed_in(self.a, them)
                    for form in sorted(self.pages):
                        if (self.pages[form].methods and "GET" not in self.pages[form].methods) or _DANGEROUS.search(form):
                            continue
                        path = form.replace("{id}", str(self.one.key))
                        if without("GET", path).status_code >= 400 and with_it("GET", path).status_code < 400:
                            closed.setdefault(str(word), []).append(form)
            finally:
                kept.stop()
            if closed:
                self.out.overrides[place] = "keep"
                self.out.said.append(f"`{place}` decides what somebody may open ({', '.join(sorted({f for fs in closed.values() for f in fs})[:4])}), so its words are kept, also those only one person has: " + ", ".join(sorted(closed)) + ".")
            elif twin._ROLE.search(c):
                self.out.missing.append(f"Whether the application decides by `{place}` what somebody may do. Only one person each has {', '.join(sorted(str(v) for v, _ in those))}, so that word is replaced. No page was seen to depend on it.")

    # -- looking at everything ---------------------------------------------------

    def concrete(self, form: str, browser: Browser) -> list[str]:
        """Addresses to try for a form: names of people, numbers of rows, and what the page above it lists."""
        if "{id}" not in form:
            return [form]
        above = form.partition("/{id}")[0]
        listed = _listed(browser("GET", above)) if above in self.pages and not _DANGEROUS.search(above) and form.count("{id}") == 1 else []
        most = min(max((max((r for r in rows if isinstance(r, int)), default=0) for rows in self.people.rows.values()), default=10), 120)
        names = [v for p in (self.one, self.two) for v in p.names.values()]
        return list(dict.fromkeys(form.replace("{id}", urllib.parse.quote(str(x), safe="@")) for x in [*names, *listed, *range(1, most + 1)]))

    def _visit(self) -> None:
        nobody, one, two = Browser(self.a.url), self.signed_in(self.a, self.one), self.signed_in(self.a, self.two)
        other, other_one = Browser(self.b.url), self.signed_in(self.b, self.one)
        self.shown: dict[str, dict[str, dict[str, set]]] = {}           # form -> who asks -> place -> rows
        self.members_only, self.by_name, self.by_number, self.elsewhere, drawn, changing = [], [], [], {}, set(), []
        self.outside_values: dict[tuple[str, str], set[str]] = {}
        own_words, unknown = sorted(self.pages.words), nobody("GET", "/no-such-page-7731")
        def state(copy=self.a):
            with copy.look() as conn:
                return [conn.execute(f"SELECT {', '.join(map(_q, t.columns))} FROM {_q(t.name)}").fetchall() for t in self.plan.tables.values() if t.personal]
        quiet = state()
        for form in sorted(self.pages):
            page = self.pages[form]
            if (page.methods and "GET" not in page.methods) or _DANGEROUS.search(form):
                if not page.methods or "GET" in page.methods:       # by its name. If it does nothing, it is sent to every copy for nothing
                    changing.append(form)
                continue
            if re.search(r"/(change|save|update|set|apply|add|edit)(?![a-z])|(change|save|update)[-_A-Z]", form):
                changing.append(form)
            found: dict[str, dict[str, set]] = {}
            fullest = 0, self.concrete(form, one)[0]
            works, misses, names = False, 0, {v for p in (self.one, self.two) for v in p.names.values()}
            for path in self.concrete(form, one):
                first = nobody("GET", path)
                if form != "/" and first.status_code < 400 and "html" in first.headers.get("content-type", "") and self._plain_text(first) == self._plain_text(unknown):
                    self.out.home.append(form)          # drawn by a script in the browser: the address means nothing to the server
                    break
                # refused without a parameter: the ones its own pages use, with the number of a person
                queries = [f"?{w}={self.two.key}" for w in own_words] if first.status_code in (400, 422) else [f"?{w}={self.two.key}" for w in page.asks]
                ways = [path] if first.status_code < 400 or not queries else []
                ways += [path + q for q in queries]
                good = False
                for way in ways or [path]:
                    for who, b in (("nobody", nobody), ("one", one), ("two", two)):
                        r = b("GET", way)
                        good |= r.status_code < 400
                        if r.status_code < 400:
                            fullest = max(fullest, (len(r.content), way))
                        if who == "nobody" and r.status_code in (401, 403):
                            self.members_only.append(way)
                        for place, rows in self.people.seen_in(r).items():
                            found.setdefault(who, {}).setdefault(place, set()).update(rows)
                        for v in set(self.real_pattern.findall(twin.words_of(r))) if self.real and r.status_code < 400 else ():
                            for t, c, _ in self.real[v]:
                                self.elsewhere.setdefault(form, {}).setdefault(f"{t}.{c}", set()).add(who)
                                self.outside_values.setdefault((form, f"{t}.{c}"), set()).add(v)
                if good and "{id}" in form:
                    said = urllib.parse.unquote(path[len(form.partition("{id}")[0]):].partition("/")[0])
                    (self.by_name if said in names else self.by_number if said.isdigit() else []).append(form)
                works |= good
                misses = 0 if good else misses + 1
                if misses >= 25:
                    break
            now = state()
            if now != quiet:
                # by this page, or by something that has only just been written down? The other copy has not been asked yet
                before = state(self.b)
                for who in (other, other_one):
                    who("GET", fullest[1])
                time.sleep(0.2)
                if state(self.b) != before:
                    changing.append(form)
                quiet = state()
            if works:
                self.shown[form] = found
                drawn |= self._drawn(form, fullest[1], one, other_one, nobody, other)
        self.members_only = [w for w in dict.fromkeys(self.members_only) if one("GET", w).status_code < 400]
        if drawn:
            self.out.settings["ADF_DECOY__PAIRED_PAGES"] = ", ".join(sorted(d.replace("{id}", "*") for d in drawn))
            self.out.said.append("Each copy draws something of its own on " + ", ".join(sorted(drawn)) + ".")
        changing = [c for c in dict.fromkeys(changing) if c not in drawn]
        if changing:
            exact = [c for c in changing if "{id}" not in c]
            self.out.settings["ADF_DECOY__CHANGING_GETS"] = ", ".join(exact)
            self.out.said.append("Merely opening these changes something: " + ", ".join(changing) + ".")
        self.out.pages = {f: {"nobody": sorted(w.get("nobody", {})), "members": sorted(w.get("one", {})), "asks": sorted(self.pages[f].asks)} for f, w in self.shown.items()}
        numbered = sorted({f.partition("/{id}")[0] for f in self.by_number} - {""})
        if numbered:
            self.out.settings["ADF_APPLICATION__OBJECT_PATH"] = "^(?:" + "|".join(map(re.escape, numbered)) + r")/\d+"

    @staticmethod
    def _plain_text(r: httpx.Response) -> str:
        return _timeless(re.sub(r"[0-9a-f]{16,}|nonce=\S+", "", r.text))

    def _drawn(self, form: str, path: str, one: Browser, other_one: Browser, nobody: Browser, other: Browser) -> set[str]:
        """Pages on which two copies with the same data write something else in the same place: a number drawn for a row, or a puzzle, which is another one every time."""
        from adf.proxy.ownview import _differing, _json, _same_form
        drawn = lambda v, w: _same_form(v, w) or len(v) == len(w) >= 8 and re.fullmatch(r"[\w-]+", v + w) is not None
        for a, b in ((nobody, other), (one, other_one)):
            x, y = a("GET", path), b("GET", path)
            differ = [(v, w) for _, v, w in _differing(_json(x), _json(y)) if isinstance(v, str) and not _LATE.search(v) and "/tmp/" not in v] if x.status_code < 400 else []
            if any(drawn(v, w) for v, w in differ) or differ and any(isinstance(v, str) and len(v) > 3 for _, v, _ in _differing(_json(x), _json(a("GET", path)))):
                return {form}
        return set()

    # -- what is meant to be seen --------------------------------------------------

    def _who_is_let_in(self) -> None:
        """A project shared with somebody stands in a table that names both. Is it such a table? The application says so: people who stand there see just these
        projects of others and no more. Three of them are asked, since the two who are asked everything may have been let into nothing."""
        self.let_in: dict[str, set] = {}
        tables, me = {t.name: t for t in self.plan.tables.values() if t.personal}, self.plan.identity
        ways: dict[str, list[tuple[str, str, str]]] = {}        # thing -> the tables that may let somebody in
        for t in tables.values():
            for who, to in t.refs.items():
                for what, thing in t.refs.items():
                    if to == me and thing in tables and thing != me:
                        ways.setdefault(thing, []).append((t.name, who, what))
        with self.a.look() as conn:
            if known := [t.members for t in tables.values() if t.members]:              # a household: that has been found out already
                self.out.settings["ADF_DECOY__MEMBER_ROWS"] = ", ".join(known)
                self._open(conn, let_in.rules(", ".join(known), self.plan))
            for thing, rules in sorted((thing, rules) for thing, rules in ways.items() if not tables[thing].members):
                key = dict(conn.execute(f"SELECT {_q(tables[thing].key)}, rowid FROM {_q(thing)}"))
                public = {r for by in self.shown.values() for place, rows in by.get("nobody", {}).items() if place.startswith(thing + ".") for r in rows}
                others = lambda rows, p: {r for r in rows if self.people.whose(thing, r) not in (None, p.key)} - public
                let = {rule: {p.key: others({key.get(k) for k in let_in.things(conn, self.plan, rule, p.key)} - {None}, p) for p in self.people.everybody} for rule in rules}
                if not any(any(by.values()) for by in let.values()):
                    # nobody has let anybody in. Said only of a table that is there for nothing else
                    self.untried += [r for r in rules if not any(k != "keep" for k in tables[r[0]].kinds.values()) and len(tables[r[0]].refs) == 2]
                    continue
                forms = sorted((f for f, by in self.shown.items() if any(place.startswith(thing + ".") for who in by.values() for place in who)), key=len)[:6]
                asked = sorted(self.people.everybody, key=lambda p: -sum(bool(by[p.key]) for by in let.values()))[:3]
                seen: dict[object, set] = {}
                for p in asked:
                    b = self.signed_in(self.a, p)
                    for path in dict.fromkeys(path for f in forms for path in self.concrete(f, b)):
                        for place, rows in self.people.seen_in(b("GET", path)).items():
                            if place.startswith(thing + "."):
                                seen.setdefault(p.key, set()).update(others(rows, p))
                good = [rule for rule in rules if any(let[rule][p.key] & seen.get(p.key, set()) for p in asked)]
                if not good:
                    continue                # they stand there, and see nothing for it
                names = ", ".join(f"{t}.{who}>{what}" for t, who, what in good)
                if all(seen.get(p.key, set()) <= set().union(*(let[rule][p.key] for rule in good)) for p in asked):
                    self.out.settings["ADF_DECOY__MEMBER_ROWS"] = ", ".join(filter(None, (self.out.settings.get("ADF_DECOY__MEMBER_ROWS", ""), names)))
                    self.out.said.append(f"Whoever stands in {' or '.join(f'`{r[0]}`' for r in good)} has been let into a row of `{thing}`, and sees it and what is in it. The site shows them just these.")
                    self._open(conn, good)
                else:
                    self.unclear.append((names, thing, sorted(forms)))
        for table, _, what in self.untried:
            self.out.said.append(f"Nobody has been let into anything by `{table}` yet, so what they would see could not be tried. It is kept back: learn again when the table is in use.")
        for names, thing, forms in self.unclear:
            self._ask([names], f"People who stand in {names.split('.')[0]} see rows of `{thing}`, but they see others as well. Do they see the first because they have been let in there?", forms)

    def _open(self, conn: sqlite3.Connection, rules: list[tuple[str, str, str]]) -> None:
        for p in (self.one, self.two):
            for (table, column), rows in let_in.rows(conn, self.plan, rules, p.key).items():
                self.let_in.setdefault(f"{table}.{column}", set()).update(rows)

    def _what_is_public(self) -> None:
        rules: dict[str, list[str]] = {}
        own = {"nobody": None, "one": self.one.key, "two": self.two.key}
        self.leaky = {form for form, by in self.shown.items() for who, places in by.items() for place, rows in places.items()
                      if self.people.kind(place) in _NEVER and any(self.people.whose(place, r) != own[who] for r in rows)}
        everybody: dict[str, set] = {}
        for form, by in self.shown.items():
            for place, rows in by.get("nobody", {}).items():
                everybody.setdefault(place, set()).update(rows)
        members: dict[str, set] = {}
        for form, by in self.shown.items():
            for place in by.get("one", {}).keys() & by.get("two", {}).keys():
                # what both of them see, and is neither's own
                rows = {r for r in by["one"][place] & by["two"][place] if self.people.whose(place, r) not in (self.one.key, self.two.key)}
                rows -= everybody.get(place, set()) | self.let_in.get(place, set())
                if rows:
                    members.setdefault(place, set()).update(rows)
        for shown, suffix in ((everybody, ""), (members, ":members")):
            for place in sorted(shown):
                self._judge(place, shown[place], suffix, rules)
        self.out.settings["ADF_DECOY__SHARED_ROWS"] = ", ".join(rules)
        for rule, why in rules.items():
            self.out.said.append(f"Meant to be seen: {rule} ({', '.join(sorted(why))}).")
        # a page may show them only if it does so by itself
        allowed = [*rules, *(q.rule for q in self.out.questions if ">" not in q.rule)]
        tables = {re.match(r"\w+", r)[0] for r in allowed}
        open_pages = sorted(form for form, by in self.shown.items() if form not in self.leaky and any(p.partition(".")[0] in tables for who in by.values() for p in who))
        # a page that takes the name of a person, and no number, is about that person
        about = {f for f in self.by_name if f not in self.by_number and f.count("{id}") == 1}
        self.out.settings["ADF_DECOY__PUBLIC_PAGES"] = ", ".join(form.replace("{id}", "{name}") if form in about else "=" + form for form in open_pages)
        ways = [re.compile("[^/]+".join(map(re.escape, f.split("{id}")))) for f in self.pages if "{id}" in f]
        self.out.settings["ADF_DECOY__CLOSED_PAGES"] = ", ".join(sorted(f for f in self.pages if "{id}" not in f and f not in open_pages and any(w.fullmatch(f) for w in ways)))

    def _judge(self, place: str, rows: set, suffix: str, rules: dict[str, list[str]]) -> None:
        table, _, column = place.partition(".")
        if place not in self.people.rows:               # a file: nothing says that it was meant for others
            pages = sorted(f for f, by in self.shown.items() if place in by.get("nobody" if not suffix else "one", {}))
            self.out.said.append(f"A hole: {', '.join(pages)} gives everybody{' who is signed in' if suffix else ''} the files of others ({place}). They are kept back from now on.")
            return
        every, kind = self.people.rows[place], self.people.kind(place)
        pages = sorted(f for f, by in self.shown.items() if any(place in by.get(w, {}) for w in (("nobody",) if not suffix else ("one", "two"))))
        who = "everybody, without signing in" if not suffix else "everybody who is signed in"
        if kind in _NEVER:
            self.out.said.append(f"A hole: {', '.join(pages)} shows {place} to {who}. It is hidden from now on.")
            return
        # beside somebody's password or key even a public name is not shown: it would tell whose the row is. Nobody meant such a page, so nobody is asked
        apart, pages = [p for p in pages if p in self.leaky], [p for p in pages if p not in self.leaky]
        for page in apart:
            self._ask([f"{place}{suffix}@{page}"], f"{page}, which gives away secrets as well, shows {who} the {column} of {'every' if rows >= every else 'some'} {table}.", [page], "closed")
        if not pages:
            return
        if any(r.partition("[")[0] == table and "[" in r and (suffix == "" or r.endswith(suffix)) and rows <= self._rows_of(r) for r in rules):
            return
        flags = [((c, v), have) for (c, v), have in self.people.flags.get(table, {}).items() if rows <= have and not every <= have and not _LATE.search(v)]
        flags.sort(key=lambda x: (not self._says(x[0], suffix), len(x[1])))
        if flags and kind not in _ASK:
            (c, v), have = flags[0]
            rule = f"{table}[{c}={v}]{suffix}"
            if self._says((c, v), suffix):
                rules.setdefault(rule, []).extend(pages)
                return
            ask = f"{', '.join(pages)} shows {who} the {column} of a {table} where {c} is {v}. Is that meant to be so?"
        elif kind in _ASK:                              # only on these pages: another may have it by mistake
            self._ask([f"{place}{suffix}@{page}" for page in pages], f"{', '.join(pages)} shows {who} the {column} of {'every' if rows >= every else 'some'} {table}. Is that meant to be so?", pages)
            return
        else:
            rule = f"{place}{suffix}"
            ask = f"{', '.join(pages)} shows {who} the {column} of {'every' if rows >= every else 'some'} {table}. Is that meant to be so?"
        beside = self._beside(place, pages, bool(suffix)) if rule == f"{place}{suffix}" else []
        if beside:
            ask = ask.replace(f"the {column} of", f"the {column} and the {' and the '.join(beside)} of", 1)
        self._ask([rule], ask, pages)
        if beside and self.out.questions[-1].rule == rule:
            self.out.questions[-1].numbers = [f"{table}.{c}" for c in beside]

    def _beside(self, place: str, pages: list[str], signed_in: bool) -> list[str]:
        """Numbers of the same row that stand next to it: the stars beside a comment. They name nobody and cannot be searched for, but whoever means one means both."""
        table, _, column = place.partition(".")
        numbers = [c for c, k in self.plan.tables[table].kinds.items() if k == "number"]
        if not numbers:
            return []
        with self.a.look() as conn:
            stored = {str(v): row for v, *row in conn.execute(f"SELECT {', '.join(map(_q, [column, *numbers]))} FROM {_q(table)}") if v not in (None, "")}
        browser, there = self.signed_in(self.a, self.one) if signed_in else Browser(self.a.url), []
        for page in [p for p in pages if "{id}" not in p][:3]:
            r = browser("GET", page)
            with contextlib.suppress(ValueError):
                todo = [r.json()] if r.status_code < 400 else []
                while todo:
                    x = todo.pop()
                    todo += x.values() if isinstance(x, dict) else x if isinstance(x, list) else []
                    if isinstance(x, dict) and (row := stored.get(str(x.get(column)))):
                        there.append({c for c, v in zip(numbers, row, strict=True) if v is not None and x.get(c) == v})
        return sorted(set.intersection(*there)) if there else []

    def _ask(self, rules: list[str], ask: str, pages: list[str], settled: str = "") -> None:
        """One question for the same thing, however many pages show it. What everybody may be shown is not asked again for members."""
        before = {r for q in self.out.questions for r in q.rule.split(", ")}
        if fresh := [r for r in rules if r not in before and r.replace(":members", "") not in before]:
            self.out.questions.append(Question(", ".join(fresh), ask, pages, settled == "published", settled))

    def _outside(self) -> None:
        """This copy has only invented people in its database. A real address on one of its pages is kept somewhere else: in a file, a second store, the program."""
        for form, places in sorted(self.elsewhere.items()):
            self.out.outside[form] = sorted(places)
            self.out.said.append(f"{form} shows {', '.join(sorted(places))} of real people, and not out of the database. It is searched for them.")
        same: dict[tuple, dict[str, list[str]]] = {}        # one name may stand in several tables, and on several pages: that is one question
        for form, places in sorted(self.elsewhere.items()):
            for place, who in sorted(places.items()):
                if (kind := self.people.kind(place)) not in _NEVER:
                    ours = "nobody" in who and kind not in _ASK and form not in self.leaky and self._in_the_program(self.outside_values[form, place])
                    same.setdefault((kind, "" if "nobody" in who else ":members", ours), {}).setdefault(form, []).append(place)
        for (_, suffix, ours), by in same.items():
            rules, what = [f"{place}{suffix}@{form}" for form, places in by.items() for place in places], " or ".join(sorted({p for places in by.values() for p in places}))
            if ours:
                self.out.said.append(f"Published with the program: the names on {', '.join(by)} ({what}) stand in its own files. They go on being shown there.")
            self._ask(rules, f"{', '.join(by)} shows {'everybody' if not suffix else 'everybody who is signed in'} the {what} of some people, from outside the database. Is that meant to be so?",
                      list(by), "published" if ours else "")

    def _in_the_program(self, values: set[str]) -> bool:
        """Does each of them stand in the files the program is made of? Then it was public before anybody had an account. A copy it keeps of its data does not count, so only
        what is written like a program is read, and nothing where uploads and logs are kept."""
        if not self.site.folder:
            return False
        if self._program is None:
            words = []
            for folder, inner, files in os.walk(self.site.folder):
                inner[:] = [x for x in inner if x.lower() not in _NOT_ITS_OWN and not x.startswith(".")]
                words += [p.read_text("utf-8", "ignore") for f in files if (p := Path(folder, f)).suffix.lower() in _PROGRAM and p.is_file() and p.stat().st_size < 5_000_000]
            self._program = "\n".join(words)
        return all(v in self._program or json.loads(f'"{v}"') in self._program for v in values)

    def _names_asked(self) -> None:
        """Pages on which somebody without an account gives a name, and which answer differently if there is one."""
        found = []
        ways = [("GET", p.form, w) for p in self.pages.values() if "{id}" not in p.form and not _DANGEROUS.search(p.form.replace("reset", "")) for w in p.asks if self._name_kind(w)]
        ways += [("POST", p.form, "") for p in self.pages.values() if "{id}" not in p.form and re.search(r"reset|forgot|recover|lost", p.form, re.I) and (not p.methods or "POST" in p.methods)]
        kinds = self.plan.tables[self.plan.identity].kinds
        # not everybody has answered a security question: several people
        some = [{kinds[c]: v for c, v in p.names.items()} for p in [self.one, self.two, *self.people.everybody][:12]]
        for method, form, field_ in ways:
            kind = self._name_kind(field_) if field_ else ""

            def said(v: dict) -> tuple:
                body = {field_: v.get(kind, "")} if field_ else {f: v[f] for f in ("email", "username") if f in v} | {"password": "x", "answer": "x", "new": "x", "repeat": "x"}
                r = Browser(self.a.url)(method, form, **({"params": body} if method == "GET" else {"json": body}))
                return r.status_code, _timeless(re.sub("|".join(map(re.escape, filter(None, v.values()))) or "$^", "N", r.text))
            nobody = said({k: "nobody.at.all@example.test" if "@" in v else "nobodyatall" for k, v in some[0].items()})
            # whoever has forgotten their password is not signed in, and names themselves: the copy must know who is meant, also if the page gives nothing away
            if any(said(v) != nobody for v in some) or method == "POST" and nobody[0] not in (404, 405, 501):
                found.append(form)
        if found:
            self._tells_names(found)

    def _tells_names(self, pages: list[str]) -> None:
        told = [p for p in self.out.settings.get("ADF_DECOY__NAME_PAGES", "").split(", ") if p]
        self.out.settings["ADF_DECOY__NAME_PAGES"] = ", ".join(dict.fromkeys([*told, *pages]))

    def _says(self, flag: tuple[str, str], suffix: str) -> bool:
        """Does this column, with this word in it, say in plain English that such a row is open?"""
        c, v = flag
        if suffix:
            return bool(_MEMBERS.match(v))
        return bool(_OPEN.match(v) or (_OPEN_COLUMN.match(c) and v in ("1", "true", "True")))

    def _rows_of(self, rule: str) -> set:
        table, c, v = re.match(r"(\w+)\[(\w+)=([^\]]*)\]", rule).groups()
        return self.people.flags[table][c, v]

    # -- other ways in -------------------------------------------------------------

    def _keys(self) -> None:
        """Is a column of tokens a key for other programs? Then a page for members opens with it and nothing else."""
        for column, by in self.people.keys.items():
            key, camel = by.get(self.one.key), re.sub(r"_(\w)", lambda m: m[1].upper(), column)
            tries = dict.fromkeys([camel, column, *(w for w in self.pages.words if _plain(w) == _plain(column)), "key", "api_key", "apiKey", "token", "access_token"])
            for page in self.members_only[:6] if key else ():
                own = self.people.seen_in(self.signed_in(self.a, self.one)("GET", page))
                for name in tries:
                    r = Browser(self.a.url)("GET", page + ("&" if "?" in page else "?") + f"{name}={key}")
                    if r.status_code < 400 and own and self.people.seen_in(r) == own:
                        return self._key_found(column, name, "in the address")
                for name, value in (("Authorization", f"Bearer {key}"), ("X-API-Key", key), (camel, key)):
                    r = Browser(self.a.url)("GET", page, headers={name: value})
                    if r.status_code < 400 and own and self.people.seen_in(r) == own:
                        return self._key_found(column, name, "in a header")

    def _key_found(self, column: str, name: str, where: str) -> None:
        self.out.settings["ADF_DECOY__KEY_FIELDS"] = name
        self.out.said.append(f"Other programs come in with the key `{column}`, sent as `{name}` {where}.")

    def _joining(self) -> None:
        """Somebody new joins, on both copies. What the copies then say differently, each has drawn for itself."""
        likely = sorted((p for p in self.pages.values() if "POST" in p.methods and "{id}" not in p.form and _JOIN.search(p.form)),
                        key=lambda p: (not re.search(r"sign[-_]?up|regist|join", p.form, re.I), not p.fields, len(p.form)))
        kinds, who = self.plan.tables[self.plan.identity].kinds, self.plan.identity
        for page in likely[:6]:
            for kind in ("json", "data"):
                told = {"username": "newcomer7731", "email": "newcomer7731@example.test", "password": "Quilt-7731!x"}
                body = {}
                for f in page.fields or {self.out.login["name"], self.out.login["password"], *(c for c, k in kinds.items() if k in ("email", "username"))}:
                    k = "password" if re.search("pass|pwd|repeat|confirm", f, re.I) else self._name_kind(f)
                    body[f] = told.get(k) or (self.people.words.get(f) or ["newcomer"])[0]
                def count(copy) -> int:
                    with copy.look() as conn:
                        return conn.execute(f"SELECT count(*) FROM {_q(who)}").fetchone()[0]
                before = count(self.a)
                a, b = Browser(self.a.url), Browser(self.b.url)
                with contextlib.suppress(httpx.HTTPError):
                    x, y = a("POST", page.form, **{kind: body}), b("POST", page.form, **{kind: body})
                    if x.status_code >= 400 or count(self.a) != before + 1:
                        continue
                    self.out.said.append(f"One joins at {page.form}.")
                    self._after_joining(page, kind, body, x, y, a, b)
                    return
        self.out.missing.append("How one joins. If the copies draw a key or a number for a new account, it would look different after a change.")

    def _after_joining(self, page: Page, kind: str, body: dict, x: httpx.Response, y: httpx.Response, a: Browser, b: Browser) -> None:
        from adf.proxy.ownview import _differing, _json, _same_form
        drawn = {n for one, two in ((x, y), *((a("GET", w), b("GET", w)) for w in self.members_only[:10])) if one.status_code < 400 for n, v, w in _differing(_json(one), _json(two))
                 if n and isinstance(v, str) and _same_form(v, w) and not _JWT.search(v) and not _LATE.search(v)}
        if drawn:
            self.out.settings["ADF_DECOY__DRAWN_FIELDS"] = ", ".join(sorted(drawn))
            self.out.said.append("Every copy draws its own " + ", ".join(sorted(drawn)) + " for a new account.")
        taken = Browser(self.a.url)("POST", page.form, **{kind: {**body, **{f: v for f in body for c, v in self.one.names.items() if self._name_kind(f) == self.plan.tables[self.plan.identity].kinds[c]}}})
        bare = lambda r: _timeless(re.sub("|".join(map(re.escape, [*map(str, body.values()), *self.one.names.values()])), "N", r.text))
        if taken.status_code != x.status_code or (taken.status_code, bare(taken)) != (x.status_code, bare(x)):
            self._tells_names([page.form])

    def _questions_by_post(self) -> None:
        asked = [f for f in {*self.pages, "/graphql", "/api/graphql"} if re.search(r"graphql|/gql\b", f, re.I)]
        found = [f for f in asked if "data" in str(self._try_json(f, {"query": "{ __typename }"}))]
        if found:
            self.out.settings["ADF_DECOY__READING_POSTS"] = ", ".join(sorted(found))
            self.out.said.append(f"{', '.join(sorted(found))} answers questions sent by POST (GraphQL).")

    def _try_json(self, path: str, body: dict):
        with contextlib.suppress(httpx.HTTPError, ValueError):
            return Browser(self.a.url)("POST", path, json=body).json()
        return None
