"""
Building a decoy's data from the real application's schema (semester 8).

The first decoy was written by hand, page by page, for one application. This builds the
data half of a decoy for any application that keeps its data in SQLite, by reading the
schema. The code half is simply a second copy of the same application, so its pages,
errors and weaknesses match because they are the same program.

HOW IT DECIDES WHAT IS PRIVATE. The IDENTITY table is the one holding passwords. A table
is PERSONAL if it is that table or refers to it, directly or through another personal
table. Everything else (products, help texts) is shared by all visitors and is copied
unchanged. Declared foreign keys are used first, then column names such as `owner_id`,
because many applications never declare them, and then the numbers themselves: a `creator_id` that
only ever holds numbers of accounts points at accounts. In doubt a table is personal, because then
the worst is that visitors see invented data where there was nothing to hide.

WHAT HAPPENS TO PERSONAL DATA. Keys, references, dates and flags stay, so every link and
id still works. Every other value is replaced by one of the same shape:

  * names, usernames and emails come from one invented person per account, so all tables
    agree on who account 7 is;
  * a password hash becomes the hash, by the same algorithm, of a crackable fake password
    the proxy can recognise if it is ever used (adf/decoy/credential.py);
  * the same real value always becomes the same fake value;
  * a value is kept only if several rows share it (a role, a zero balance), since such a
    value identifies nobody. It stays in its row, though, where it may still tell something:
    a column declared `mixed` hands these values round as well (adf/decoy/mixed.py).

It is a proposal, not a guarantee. `describe` prints every decision for a person to read,
and `overrides` corrects it. `surviving_values` then checks the result independently.

AT THE MOMENT OF THE MOVE a visitor already knows some real values, their own account at
least. `Overlay` keeps those true inside the twin and hides every other real value, also
where the application stores it outside its database.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import hmac
import json
import random
import re
import secrets
import shutil
import sqlite3
import struct
import urllib.parse
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from adf import nested
from adf.decoy import since, stored_password, xml_body
from adf.decoy.mixed import Mixed
from adf.decoy.mixed import plain as _plain
from adf.decoy.credential import honey_password
from adf.decoy.world import _FIRST, _LAST

_REFERS_TO_A_PERSON = re.compile(
    r"^(user|owner|account|customer|member|author|employee|client|patient|student)_?id$", re.I)

#: A reference to something, whoever it is: `creator_id`, `createdBy`, `assignee`.
_REFERS = re.compile(r"^(?P<what>\w+?)(_ids?|Ids?|ID)$|^\w+(_by|By)$|^(owner|author|creator|sender|recipient|receiver|assignee)$")
#: Where something stands in a list. The twin has the same rows, and in another order every list would look wrong.
_PLACE = re.compile(r"^(position|index|sort(_?order)?|order(_?index)?|rank|seq(uence)?)$", re.I)
#: Columns with a word of the program's own in them. Asked only where nobody has written anything yet: otherwise what is in them decides.
_SETTING = re.compile(r"^key$|(^|_)(kind|type|mode|method|lang(uage)?|locale|theme|colou?r|time_?zone|currency|status|provider|permissions?|hash|mime)$", re.I)
#: What somebody is, in a word: `role`, `userRole`, `job_title`.
_ROLE = re.compile(r"(^|_)(role|job|department|occupation|profession)(_?(name|title))?$|(Role|JobTitle)$", re.I)
_ROLES = ["auditor", "dispatcher", "registrar", "storekeeper", "paymaster", "estimator", "archivist", "bookkeeper"]
_ADDRESS = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{1,20}://)([^\s/?#@]*@)?(\[[0-9A-Fa-f:.]+\]|[^\s/?#:@\[]+)(:\d{1,5})?([^\s]*)")
#: Seconds or thousandths since 1970, in a column that says so.
_MOMENT = re.compile(r"(^|_)(ts|time|timestamp|date|created|updated|modified|expires?|on|at)$|(Ts|Time|Date|At|On)$|^(created|updated|modified)", re.I)

#: First match wins. Order matters: `passwordHint` is a secret, not a password.
_BY_NAME = [
    ("password", re.compile(r"^(password|passwd|pwd|pass)(_?hash)?$", re.I)),
    ("email", re.compile(r"e?_?mail", re.I)),
    ("username", re.compile(r"^(user_?name|login|handle)$", re.I)),
    ("card", re.compile(r"card_?(num|no)|^pan$|iban|account_?(num|no)", re.I)),
    ("phone", re.compile(r"phone|mobile|^tel", re.I)),
    ("ip", re.compile(r"(^|_)ip$|Ip$|ip_?addr", re.I)),
    ("street", re.compile(r"street|address(_?line)?", re.I)),
    ("city", re.compile(r"city|town", re.I)),
    ("shape", re.compile(r"zip|post_?code|postal", re.I)),
    ("keep", re.compile(r"^(state|country|region)$", re.I)),       # identifies nobody alone
    ("token", re.compile(r"token|secret|credential|(public|private|api)_?key|aaguid|session", re.I)),
    ("name", re.compile(r"^((full|first|last|display|real)?_?name|nick(_?name)?)$", re.I)),
]
#: The same for form fields that match no column. Only what is private in any application.
_FIELDS = [("password", re.compile(r"pass(word|wd|phrase)?|pwd", re.I)),
           *((k, p) for k, p in _BY_NAME if k in ("email", "card", "phone", "token"))]
#: What the application can be expected to accept. Nothing: only the letters are changed.
_ORDINARY = {"email": re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), "password": re.compile(r"(?!)"), "username": re.compile(r"(?!)")}
_PASSING = re.compile(r"\d{4,8}|eyJ[\w-]+\.[\w-]+\.[\w-]*")
_HASHES = {32: "md5", 40: "sha1", 64: "sha256", 96: "sha384", 128: "sha512"}
_DIGEST = re.compile(r"[0-9a-fA-F]{32,}")
_STREETS = ["Harbour Lane", "Mill Road", "Station Street", "Orchard Way", "Bridge Street", "Elm Grove"]
_CITIES = ["Ashford", "Brookfield", "Carlton", "Denham", "Eastleigh", "Fairview"]
_TEXTS = ["Submitted for review.", "No further action needed.", "Please confirm the details.",
          "Updated after the last call.", "Waiting for a reply.", "Checked and approved.",
          "Same as last month.", "Will follow up next week."]


@dataclass
class Table:
    name: str
    columns: dict[str, str]                 # name -> declared type
    key: str                                # primary key column, or "rowid"
    refs: dict[str, str]                    # column -> table it refers to
    personal: bool = False
    why: str = ""
    kinds: dict[str, str] = field(default_factory=dict)
    #: A household, a team, a company: its things are nobody's own, and who belongs to it stands in another table. `user_groups.user_id>group_id`
    members: str = ""
    #: Of the table of people: roles that sound like the site's staff, and are a place in one's own household. On Homebox everybody who joins is an `owner`.
    ordinary: list[str] = field(default_factory=list)


@dataclass
class Plan:
    identity: str
    tables: dict[str, Table]

    def describe(self) -> str:
        out = [f"identity table: {self.identity}"]
        for t in sorted(self.tables.values(), key=lambda t: (not t.personal, t.name)):
            if not t.personal:
                out.append(f"  copied    {t.name}")
                continue
            changed = ", ".join(f"{c}={k}" for c, k in t.kinds.items() if k != "keep")
            kept = ", ".join(c for c, k in t.kinds.items() if k == "keep" and c != t.key and c not in t.refs)
            out.append(f"  replaced  {t.name} ({t.why}): {changed or 'nothing'}" + (f" | kept: {kept}" if kept else ""))
        return "\n".join(out)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({"identity": self.identity, "tables": {
            n: vars(t) for n, t in self.tables.items()}}, indent=1), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Plan:
        d = json.loads(path.read_text(encoding="utf-8"))
        return cls(d["identity"], {n: Table(**t) for n, t in d["tables"].items()})


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def read_plan(conn: sqlite3.Connection, *, identity: str | None = None,
              overrides: dict[str, str] | None = None) -> Plan:
    """Work out which columns to replace. `overrides` maps "Table.column" to a kind or
    "keep", and "Table" to "public", "personal" or "household". "people:ordinary" holds roles that
    are nothing but a place in one's own household."""
    overrides = overrides or {}
    tables: dict[str, Table] = {}
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                "AND name NOT LIKE 'sqlite_%'").fetchall():
        info = conn.execute(f"PRAGMA table_info({_q(name)})").fetchall()
        keys = [c[1] for c in info if c[5]]
        tables[name] = Table(
            name, {c[1]: (c[2] or "").upper() for c in info}, keys[0] if len(keys) == 1 else "rowid",
            {r[3]: r[2] for r in conn.execute(f"PRAGMA foreign_key_list({_q(name)})").fetchall()})

    if identity is None:
        named = [t.name for t in tables.values() if any(_BY_NAME[0][1].match(c) for c in t.columns)]
        if len(named) > 1:                          # a shared link may have a password too, but nobody's name
            called = [n for n in named if any(p.match(c) for c in tables[n].columns for k, p in _BY_NAME if k in ("email", "username"))]
            named = called if len(called) == 1 else named
        if len(named) != 1:
            raise ValueError(f"expected exactly one table with a password column, found {named}; "
                             "pass identity= to choose")
        identity = named[0]
    tables[identity].personal, tables[identity].why = True, "holds the passwords"
    for t in tables.values():
        for c in t.columns:
            if c != t.key and c not in t.refs and _REFERS_TO_A_PERSON.match(c):
                t.refs[c] = identity
    accounts = {v for (v,) in conn.execute(f"SELECT {_q(tables[identity].key)} FROM {_q(identity)}")}
    for t in tables.values():
        for c in t.columns:
            if t.name != identity and c != t.key and c not in t.refs and (to := _refers_to(conn, t, c, tables, identity, accounts)):
                t.refs[c] = to

    def spread() -> None:
        changed = True
        while changed:
            changed = False
            for t in tables.values():
                hit = next((c for c, to in t.refs.items() if to in tables and tables[to].personal), None)
                if not t.personal and hit:
                    t.personal, t.why, changed = True, f"{hit} refers to {t.refs[hit]}", True
    spread()
    for name, choice in overrides.items():
        if name in tables and choice == "household" and (by := memberships(tables, identity).get(name)):
            tables[name].personal, tables[name].members, tables[name].why = True, by[0], f"belongs to those who stand in {by[0].partition('.')[0]}"
            spread()
    for name, choice in overrides.items():
        if name in tables and choice != "household":
            tables[name].personal, tables[name].why = choice == "personal", "override"
    tables[identity].ordinary = [r for r in overrides.get(f"{identity}:ordinary", "").split(", ") if r]
    for t in tables.values():
        if t.personal:
            for c in t.columns:
                t.kinds[c] = overrides.get(f"{t.name}.{c}") or _kind(conn, t, c, people=t.name == identity)
    return Plan(identity, tables)


def memberships(tables: dict[str, Table], identity: str) -> dict[str, list[str]]:
    """Tables that may stand for a household, a team or a company -> where its members are written down. Something with content of its own has to belong to it: who has which role stands
    in such a table too, and a role owns nothing."""
    out: dict[str, list[str]] = {}
    for m in tables.values():
        who, what = [c for c, to in m.refs.items() if to == identity], [(c, to) for c, to in m.refs.items() if to != identity and to in tables]
        if m.name != identity and len(who) == 1 and len(what) == 1 and not set(m.columns) - {*m.refs, m.key} - {c for c in m.columns if re.search(r"(_at|At|date|role|rank|level|position|order)$", c, re.I)}:
            out.setdefault(what[0][1], []).append(f"{m.name}.{who[0]}>{what[0][0]}")
    has_things = lambda name: any(name in t.refs.values() and t.name != identity and len(t.columns) - len(t.refs) >= 3 for t in tables.values())
    return {name: by for name, by in out.items() if has_things(name) and not any(to == identity for to in tables[name].refs.values())}


def households(conn: sqlite3.Connection, plan: Plan) -> dict[object, object]:
    """person -> the one who stands for everybody they share something with, themselves in most cases. Only those are in it who share something."""
    first: dict[object, object] = {}

    def top(k):
        while first.get(k, k) != k:
            k = first[k]
        return k
    for t in plan.tables.values():
        if t.members:
            table, who, what = re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups()
            of: dict[object, object] = {}
            for person, thing in conn.execute(f"SELECT {_q(who)}, {_q(what)} FROM {_q(table)} ORDER BY rowid"):
                a, b = top(of.setdefault(thing, person)), top(person)
                if a != b:
                    first[b] = a
    return {k: top(k) for k in first}


def _refers_to(conn: sqlite3.Connection, t: Table, column: str, tables: dict[str, Table], identity: str, accounts: set) -> str:
    """Which table an undeclared reference points at, "" for none. By its name if a table is called so, otherwise by what is in it."""
    m = _REFERS.match(column)
    if not m:
        return ""
    plain = lambda name: name.replace("_", "").lower()
    what = plain(m["what"] or "")
    named = next((n for n in tables if what and plain(n) in (what, what + "s", what + "es", re.sub("y$", "ies", what))), "")
    if named:
        return named if named != t.name else ""
    values = {v for (v,) in conn.execute(f"SELECT DISTINCT {_q(column)} FROM {_q(t.name)}") if v not in (None, "")}
    return identity if values and values <= accounts else ""


def _enumerated(conn: sqlite3.Connection, table: str) -> set[str]:
    """Columns the database itself allows only a few words in, such as a role. The words are in its schema, and another one is refused."""
    (sql,) = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone()
    return set(re.findall(r"""CHECK\s*\(\s*["`\[]?(\w+)["`\]]?\s+IN\s*\(""", sql or "", re.I))


def _several_each(conn: sqlite3.Connection, t: Table) -> bool:
    """Do any two rows of this table belong to the same account, or to the same row of another table?"""
    return any(conn.execute(f"SELECT 1 FROM {_q(t.name)} WHERE {_q(c)} IS NOT NULL GROUP BY {_q(c)} HAVING count(*) > 1 LIMIT 1").fetchone() for c in t.refs)


def _yes_or_no(conn: sqlite3.Connection, t: Table, column: str) -> bool:
    """`email_reminders_enabled` is no address, although it is called like one."""
    values = {v for (v,) in conn.execute(f"SELECT DISTINCT {_q(column)} FROM {_q(t.name)} LIMIT 4") if v not in (None, "")}
    return bool(values) and all(isinstance(v, int) for v in values) and values <= {0, 1}


def _names_a_row(conn: sqlite3.Connection, t: Table, column: str) -> bool:
    """A number that says which row is meant, in a table the plan did not find: `default_project_id`, `ancestor_id` in a table about projects, `entity_id` beside
    `entity_type`. Rows keep their numbers in the twin, so this one must stay too. Only if there is such a row for every one of them: `tax_id` has none."""
    m = _REFERS.match(column)
    if not m or not m["what"]:
        return False
    values = {v for (v,) in conn.execute(f"SELECT DISTINCT {_q(column)} FROM {_q(t.name)}") if v not in (None, "", 0)}
    if not values or not all(isinstance(v, int) for v in values):
        return False
    names = [n for (n,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
    plain = lambda name: name.replace("_", "").lower()
    called = [n for n in names if any(plain(m["what"]).endswith(one) for one in {plain(n), re.sub("s$", "", plain(n)), re.sub("ies$", "y", plain(n))} if len(one) > 2)]
    beside = {c.lower() for c in t.columns} & {f"{m['what']}_type".lower(), f"{m['what']}type".lower()}
    keys = lambda tables: {v for n in tables for (v,) in conn.execute(f"SELECT rowid FROM {_q(n)}")}
    return any(values <= keys([n]) for n in {*called, *t.refs.values()}) or bool(beside) and values <= keys(names)


def _kind(conn: sqlite3.Connection, t: Table, column: str, people: bool = False) -> str:
    declared = t.columns[column]
    if column == t.key or column in t.refs or column in _enumerated(conn, t.name):
        return "keep"
    if "DATE" in declared or "TIME" in declared or re.search(r"(_at|At|_?date)$", column):
        return "keep"
    if column.lower() == "state" and any(re.search(r"city|street", c, re.I) for c in t.columns):
        return "city"                   # part of an address, not the state of a job
    if _PLACE.match(column) or _names_a_row(conn, t, column) or _yes_or_no(conn, t, column):
        return "keep"
    for kind, pattern in _BY_NAME:
        if pattern.search(column):
            if column.lower() == "name" and not people and _several_each(conn, t):
                break                   # somebody has many of them: tags, projects, lists. Nobody has many names
            return kind
    values = [v for (v,) in conn.execute(f"SELECT {_q(column)} FROM {_q(t.name)}") if v not in (None, "")]
    if not values or "BOOL" in declared or declared == "TINYINT(1)" or set(values) <= {0, 1}:
        return "keep"
    if all(isinstance(v, (int, float)) or re.fullmatch(r"-?\d+(\.\d+)?", str(v)) for v in values):
        moments = _MOMENT.search(column) and all(1e9 <= float(v) < 2.5e9 or 1e12 <= float(v) < 2.5e12 for v in values)
        return "keep" if moments else "number"
    if any(_json_in(v) is not None for v in values) and all(v == "null" or _json_in(v) is not None for v in values):
        return "json"
    if all(re.fullmatch(r"[\w./-]+/[\w.-]+\.\w{2,4}", str(v)) for v in values):
        return "path"
    if len(values) > 1 and len(set(map(len, map(str, values)))) == 1 and all(re.fullmatch(r"(?=\D*\d)[\w-]{20,}", str(v)) for v in values):
        return "token"                  # all of one length, no spaces, digits in each: a machine made them
    return "text"


def _json_in(value):
    """What a column holds that keeps JSON in a text, None for any other text."""
    if not isinstance(value, str) or value[:1] not in ("{", "["):
        return None
    try:
        return nested.loads(value)
    except ValueError:
        return None


def _each_leaf(x, change, name: str = ""):
    """The same object with every text and number in it changed by `change(the name it stands under, itself)`."""
    if isinstance(x, dict):
        return {k: _each_leaf(v, change, k) for k, v in x.items()}
    if isinstance(x, list):
        return [_each_leaf(v, change, name) for v in x]
    return x if x is None or isinstance(x, bool) else change(name, x)


_IN_JSON = re.compile(r'"(?:[^"\\]|\\.)*"(\s*:)?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?')


def _changed_json(text: str, change) -> str:
    """`text` with its leaves changed, and everything else as it was written: spaces, order, the way a character is escaped."""
    old, new = [], []
    _each_leaf(json.loads(text), lambda name, v: (old.append(v), new.append(change(name, v))))
    todo = iter(zip(old, new, strict=True))

    def one(m: re.Match) -> str:
        if m[1]:
            return m[0]             # a name
        a, b = next(todo)
        return m[0] if a == b else json.dumps(b, ensure_ascii=False)
    try:
        out = _IN_JSON.sub(one, text)
        if next(todo, None) is None and json.loads(out) == _each_leaf(json.loads(text), change):
            return out
    except (StopIteration, ValueError, RuntimeError):
        pass                        # the same name twice in one object
    return json.dumps(_each_leaf(json.loads(text), change), ensure_ascii=False)


class _Leaves:
    """What is private in a column that holds JSON: settings, a saved search, the parts of a form. Its structure stays, or the application could not read it.
    A text that several rows have is the application's own, except for the names of people in it: `assignee = anil70`."""

    def __init__(self, conn: sqlite3.Connection, plan: Plan, table: str, column: str) -> None:
        me = plan.tables[plan.identity]
        self.called = {str(v) for c, k in me.kinds.items() if k in ("username", "email", "name") for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(me.name)}")
                       if v and len(str(v)) >= 4}
        self.pattern = re.compile(rf"(?<!\w)(?:{_any_of(self.called).pattern})(?!\w)") if self.called else re.compile(r"$^")
        self.text = {r: v for r, v in conn.execute(f"SELECT rowid, {_q(column)} FROM {_q(table)}") if _json_in(v) is not None}
        self.rows = [(r, _json_in(v)) for r, v in self.text.items()]
        self.often: Counter = Counter()
        for _, x in self.rows:
            mine: set = set()
            _each_leaf(x, lambda name, v, mine=mine: mine.add((name, self.pattern.sub("\0", v) if isinstance(v, str) else v)))
            self.often.update(mine)

    def kind(self, name: str, v) -> str:
        if isinstance(v, (int, float)):
            return "keep" if abs(v) < 1000 or _PLACE.match(name) or _MOMENT.search(name) or _REFERS.match(name) or self.often[name, v] > 1 else "number"
        if not v or re.fullmatch(r"\d{4}-\d\d-\d\d([T ][\d:.]+\S{0,6})?", v):
            return "keep"
        kind = next((k for k, p in _BY_NAME if p.search(name)), "text")
        if kind in ("keep", "text") and self.often[name, self.pattern.sub("\0", v)] > 1:
            return "named" if self.pattern.search(v) else "keep"
        return "text" if kind == "keep" else kind

    def leaves(self, x) -> list[tuple[str, object, str]]:
        out: list = []
        _each_leaf(x, lambda name, v: out.append((name, v, self.kind(name, v))))
        return out


class _Faker:
    """Every fake value is a keyed function of the real one, so equal stays equal."""

    def __init__(self, seed: int | str, domain: str, places: dict | None = None) -> None:
        #: Where each person stands in their table, for programs that give people random identifiers instead of numbers.
        self.seed, self.domain, self.places = seed, domain, places or {}

    def rng(self, *parts) -> random.Random:
        message = nested.whole("\x1f".join(str(p) for p in parts)).encode()
        return random.Random(hmac.new(f"twin:{self.seed}".encode(), message, hashlib.sha256).digest())

    def person(self, uid) -> tuple[str, str]:
        if not isinstance(uid, int):
            uid = self.places[uid] if uid in self.places else self.rng("person", uid).randrange(400)
        # a bijection over the name pool, so no two of the first 400 accounts share a name
        size = len(_FIRST) * len(_LAST)
        i = (uid * 137 + self.rng("salt").randrange(size)) % size
        suffix = "" if uid < size else str(uid // size + 1)
        return _FIRST[i // len(_LAST)], _LAST[i % len(_LAST)] + suffix

    def value(self, kind: str, real, uid: int | None, low, high):
        if isinstance(real, bytes):
            return invented_file(self.rng("file", hashlib.sha256(real).hexdigest()), real)
        rng = self.rng(kind, real)
        first, last = self.person(uid if uid is not None else rng.randrange(400))
        digits = lambda n: str(rng.randint(1, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(n - 1))
        text = str(real)
        if kind == "name":
            return f"{first} {last}"
        if kind == "username":
            return f"{first}.{last}".lower()
        if kind == "email":
            return f"{first}.{last}@{self.domain}".lower()
        if kind == "password":
            password = honey_password(self.seed, uid if uid is not None else 0)
            if stored_password.is_salted(text):
                salt = self.shape(rng, stored_password.salt_of(text))
                return stored_password.stored_like(text, password, salt) or self.shape(rng, text)
            if not _DIGEST.fullmatch(text):
                return password                 # this application keeps it as it is
            algorithm = _HASHES.get(len(text)) if re.fullmatch(r"[0-9a-f]+", text) else None
            return hashlib.new(algorithm, password.encode()).hexdigest() if algorithm else self.shape(rng, text)
        if kind in ("phone", "card"):
            out = "".join(str(rng.randint(0, 9)) if ch.isdigit() else ch for ch in text)
            out = re.sub(r"\d", str(rng.randint(1, 9)) if not re.match(r"\D*0", text) else "0", out, count=1)
            if isinstance(real, int) and out[0] == "9" and len(out) == 16:
                out = "8" + out[1:]             # above 2**53 a program in JavaScript rounds the last digit
            if kind == "card" and out.isdigit():
                right = _luhn(out)
                if _luhn(text) == text:
                    out = right
                elif out == right:              # a wrong number stays wrong
                    out = out[:-1] + str((int(out[-1]) + 1) % 10)
            return int(out) if isinstance(real, int) else out
        if kind == "ip":
            return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        if kind == "street":
            return f"{rng.randint(1, 180)} {rng.choice(_STREETS)}"
        if kind == "city":
            return rng.choice(_CITIES)
        if kind == "number":
            places = len(text.partition(".")[2])
            fake = rng.uniform(float(low), float(high))
            out = f"{fake:.{places}f}" if places else str(round(fake))
            return out if isinstance(real, str) else (float(out) if places else int(out))
        if kind == "path":
            head, _, tail = text.rpartition("/")
            return f"{head}/{digits(8)}.{tail.rpartition('.')[2]}"
        if kind == "text":
            if m := _ADDRESS.fullmatch(text):
                return self.address(rng, m)
            # A short single word is an answer or a label; anything longer is prose. The
            # number keeps two different real values from sharing one fake.
            if " " not in text and len(text) < 24:
                return f"{rng.choice(_LAST)}{rng.randint(10, 99)}"
            return f"{rng.choice(_TEXTS)[:-1]} (ref {rng.randint(1000, 9999)})."
        return self.shape(rng, text)

    def other(self, kind: str, real, uid: int | None, low, high, taken: set | frozenset = frozenset(), most: int | None = None):
        """A value that is not the real one. There are few towns: drawn by chance, a person's own came back as the invented one,
        was taken for a value that everybody shares, and a guess of it was left as it is. Nor one of `taken`, for a column
        that allows each value once. Nor longer than `most` letters."""
        short = lambda v: v[:most] if isinstance(v, str) else v
        out = short(self.value(kind, real, uid, low, high))
        for n in range(60):
            if out not in taken and (str(out) != str(real) or kind in ("number", "password")):
                break
            again = _Faker(f"{self.seed}:again{n}", self.domain, self.places)
            out = short(again.value(kind, real, None, low, high) if n < 30 or not isinstance(real, str) else self.shape(again.rng(kind, real), real))
        return out

    def address(self, rng: random.Random, m: re.Match) -> str:
        """https://hooks.example.com/T01/key: another one of the same form. A sentence in its place was refused by Homebox, which looks at what is typed (2026-12-31). The way to it and
        the end of its name stay, and so does this computer; all else can say who somebody is, or be the key to something."""
        way, who, host, port, rest = m.groups(default="")
        if re.fullmatch(r"[\d.]+", host):
            host = host if host.startswith("127.") else f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        elif host.lower() != "localhost" and not host.startswith("["):
            name, dot, end = host.rpartition(".")
            host = self.shape(rng, name) + dot + end if dot else self.shape(rng, host)
        parts = re.split(r"(%[0-9A-Fa-f]{2}|[?&][\w.-]+=)", rest)             # what a value is called stays, and what is written with a % can still be read
        return way + self.shape(rng, who) + host + port + "".join(p if i % 2 else self.shape(rng, p) for i, p in enumerate(parts))

    def role(self, real, taken: set) -> str | None:
        """For a role only one person has. As a name with a number it told AI agents that the site is an imitation. None if no word is left."""
        gone = {str(t).lower() for t in taken}
        free = [w for w in _ROLES if w not in gone]
        if not free or not isinstance(real, str):
            return None
        word = self.rng("role", real).choice(free)
        return word.upper() if real.isupper() else word.capitalize() if real[:1].isupper() else word

    def leaf(self, about: _Leaves, called: dict[str, str], uid: int | None):
        """What stands for one text or number in a column that holds JSON."""
        def change(name: str, v):
            kind = about.kind(name, v)
            if kind == "keep":
                return v
            if kind == "named":
                return about.pattern.sub(lambda m: called.get(m[0], m[0]), v)
            if kind == "number":
                return type(v)(self.value("phone", int(abs(v)), None, 0, 0)) * (1 if v > 0 else -1)
            return self.shape(self.rng("leaf", name, v), v) if kind == "text" and " " not in v and len(v) < 24 else str(self.other(kind, v, uid, 0, 0))
        return change

    @staticmethod
    def shape(rng: random.Random, text: str) -> str:
        """Random characters of the same classes in the same places."""
        hexadecimal = bool(re.fullmatch(r"[0-9a-f-]+", text))
        letters = "abcdef" if hexadecimal else "abcdefghijklmnopqrstuvwxyz"
        return "".join(str(rng.randint(0, 9)) if ch.isdigit() else rng.choice(letters) if ch.islower()
                       else rng.choice(letters).upper() if ch.isupper() else ch for ch in text)


def _is_picture(content: bytes) -> bool:
    return content[:4] in (b"\x89PNG", b"GIF8") or content[:2] == b"\xff\xd8" or (content[:4] == b"RIFF" and content[8:12] == b"WEBP")


def invented_file(rng: random.Random, real: bytes) -> bytes:
    """What stands for a file somebody uploaded: a picture for a picture, or a page would show a broken one. As long as the real one
    where that is possible, since many sites show the size. No two are the same."""
    if _is_picture(real):
        chunk = lambda name, data: struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
        out = [b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(b"\0" + rng.randbytes(3), 0)),
               chunk(b"IEND", b"")]
        mark = b"id\0" + rng.randbytes(8).hex().encode()
        return out[0] + chunk(b"tEXt", mark + b"." * (len(real) - sum(map(len, out)) - len(mark) - 12)) + out[1]
    mark = rng.randbytes(8).hex().encode()
    text = b" ".join([mark, *(t.encode() for t in _TEXTS)])
    return (text * (len(real) // len(text) + 1))[:max(len(real), len(mark))]


def _luhn(digits: str) -> str:
    body = digits[:-1]
    total = sum(sum(divmod(int(d) * (2 if i % 2 == 0 else 1), 10)) for i, d in enumerate(reversed(body)))
    return body + str(-total % 10)


def _vacuum(conn: sqlite3.Connection, plan: Plan) -> None:
    """VACUUM, and every row keeps its number: a row of the twin stands for the row of the same number in the real database. SQLite numbers the rows of a
    table anew that has neither a key nor an index (found on 2026-12-30: after a row had been deleted, its people got invented answers about themselves)."""
    numbers = lambda: {t: [r for (r,) in conn.execute(f"SELECT rowid FROM {_q(t)} ORDER BY rowid")] for t in plan.tables if t not in without}
    without = {t for (t, sql) in conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'") if re.search(r"\bWITHOUT\s+ROWID\b", sql or "", re.I)}
    before, bare = numbers(), [t for t in plan.tables if not conn.execute(f"PRAGMA index_list({_q(t)})").fetchall()]
    for n, t in enumerate(bare):
        conn.execute(f"CREATE INDEX adf_keeps_rows_{n} ON {_q(t)} ({_q(next(iter(plan.tables[t].columns)))})")
    conn.commit()
    conn.execute("VACUUM")
    for n in range(len(bare)):
        conn.execute(f"DROP INDEX adf_keeps_rows_{n}")
    conn.commit()
    if numbers() != before:
        raise RuntimeError("SQLite has numbered the rows of the copy anew")


#: How a mirror (adf/protect/postgres.py) says how long a text may be. SQLite itself does not mind, whatever an application has declared.
_AT_MOST = re.compile(r"TEXT\((\d+)\)")


def build_twin(source: Path, out: Path, *, seed: int, identity: str | None = None,
               overrides: dict[str, str] | None = None) -> Plan:
    """Write a copy of `source` with every personal value replaced."""
    shutil.copyfile(source, out)
    conn = sqlite3.connect(out)
    try:
        plan = read_plan(conn, identity=identity, overrides=overrides)
        faker, once = _Faker(seed, _common_domain(conn, plan), _places(conn, plan)), _unique_columns(source, plan)
        belongs = _owners(conn, plan) if any(k == "mixed" for t in plan.tables.values() for k in t.kinds.values()) else {}
        mixed = Mixed(conn, plan, belongs, seed)
        names_of: dict[object, dict[str, object]] = {}              # person -> invented name -> what it stands for, in all tables: "Asha" and "Asha's phone" are two
        for t in sorted(plan.tables.values(), key=lambda t: t.name != plan.identity):
            columns = [c for c, k in t.kinds.items() if k not in ("keep", "json")] if t.personal else []
            if not columns:
                continue
            person = t.key if t.name == plan.identity else next(
                (c for c, to in t.refs.items() if to == plan.identity), None)
            rows = conn.execute(f"SELECT rowid, {_q(person) if person else 'NULL'}, "
                                f"{', '.join(map(_q, columns))} FROM {_q(t.name)}").fetchall()
            shared, span, taken, held = {}, {}, {}, {}
            together, stands_for = _unique_together(conn, t.name), {}           # column -> invented value -> the real one
            longest = {c: int(m[1]) for c in columns if (m := _AT_MOST.fullmatch(t.columns[c]))}
            for i, c in enumerate(columns, start=2):
                values = [r[i] for r in rows if r[i] not in (None, "")]
                taken[c] = set(values) if c in once else set()          # the real ones too: they stand there until their row is written
                shared[c] = {v for v, n in Counter(values).items() if n > 1}
                if t.kinds[c] == "text" and _ROLE.search(c):
                    held[c] = set(values)
                if t.kinds[c] == "number":
                    numbers = [float(v) for v in values]
                    span[c] = (min(numbers), max(numbers)) if numbers else (0, 0)
            for row in rows:
                new, called = [], {}            # two names of one person need two invented ones, or neither can be turned back
                for c, real in zip(columns, row[2:], strict=True):
                    kind = t.kinds[c]
                    if kind == "mixed":
                        if real in shared[c] and mixed.has(c, real):
                            new.append(mixed.stand_in(c, real, mixed.ref(belongs.get(t.name, {}).get(row[0]))))
                            continue
                        kind = "text"
                    keepable = kind in ("number", "text", "path") and real in shared[c] and not isinstance(real, bytes)
                    also = {fake for fake, of in called.items() if of != real} if kind in ("name", "username") else set()
                    if kind in ("name", "username") and row[1] is not None:
                        also |= {fake for fake, of in names_of.get(row[1], {}).items() if of != real}
                    if c in together or c in held:      # only the pair must be unique: two different ones may not become the same
                        also |= {fake for fake, of in stands_for.setdefault(c, {}).items() if of != real}
                    new.append(real if real in (None, "") or keepable else
                               c in held and faker.role(real, taken[c] | also | held[c]) or
                               faker.other(kind, real, row[1], *span.get(c, (0, 0)), taken[c] | also, longest.get(c)))
                    if kind in ("name", "username"):
                        called[new[-1]] = real
                        if row[1] is not None and real not in (None, ""):
                            names_of.setdefault(row[1], {})[new[-1]] = real
                    if c in together or c in held:
                        stands_for[c][new[-1]] = real
                    if c in once:
                        taken[c].add(new[-1])
                conn.execute(f"UPDATE {_q(t.name)} SET {', '.join(f'{_q(c)} = ?' for c in columns)} "
                             "WHERE rowid = ?", (*new, row[0]))
        _write_json(source, conn, plan, faker)
        conn.commit()
        _vacuum(conn, plan)             # or the real values stay readable in freed pages
    finally:
        conn.close()
    return plan


def _write_json(source: Path, conn: sqlite3.Connection, plan: Plan, faker: _Faker) -> None:
    """Columns that hold JSON, when it is known what everybody is called now."""
    where = [(t, c) for t in plan.tables.values() if t.personal for c, k in t.kinds.items() if k == "json"]
    if not where:
        return
    real = sqlite3.connect(source)
    try:
        me = plan.tables[plan.identity]
        names = [c for c, k in me.kinds.items() if k in ("username", "email", "name")]
        select = f"SELECT rowid, {', '.join(map(_q, names))} FROM {_q(me.name)}" if names else "SELECT 0 WHERE 0"
        now = {r[0]: r[1:] for r in conn.execute(select)}
        called = {str(a): str(b) for r in real.execute(select) for a, b in zip(r[1:], now[r[0]], strict=True) if a}
        belongs = _owners(real, plan)
        for t, c in where:
            about = _Leaves(real, plan, t.name, c)
            for row, text in about.text.items():
                invented = _changed_json(text, faker.leaf(about, called, belongs.get(t.name, {}).get(row)))
                conn.execute(f"UPDATE {_q(t.name)} SET {_q(c)} = ? WHERE rowid = ?", (invented, row))
    finally:
        real.close()


def _places(conn: sqlite3.Connection, plan: Plan) -> dict:
    who = plan.tables[plan.identity]
    keys = [k for (k,) in conn.execute(f"SELECT {_q(who.key)} FROM {_q(who.name)} ORDER BY rowid")] if who.key else []
    return {} if all(isinstance(k, int) for k in keys) else {k: n for n, k in enumerate(keys, start=1)}


def _common_domain(conn: sqlite3.Connection, plan: Plan) -> str:
    """The organisation's own mail domain. It is on every public page, and a decoy whose
    staff all use another one gives itself away."""
    t = plan.tables[plan.identity]
    for other in [t, *plan.tables.values()]:
        for c, kind in other.kinds.items():
            if kind == "email":
                found = Counter(str(v).rpartition("@")[2] for (v,) in conn.execute(
                    f"SELECT {_q(c)} FROM {_q(other.name)} WHERE {_q(c)} LIKE '%@%'"))
                if found:
                    return found.most_common(1)[0][0]
    return "example.com"


def private_values(conn: sqlite3.Connection, plan: Plan) -> dict[str, str]:
    """Every replaced value worth recognising -> "table.column". Values that several rows
    share, and ones too short to identify anything, are left out."""
    out: dict[str, str] = {}
    for t in plan.tables.values():
        for c, kind in t.kinds.items() if t.personal else ():
            if kind == "keep":
                continue
            if kind == "json":
                about = _Leaves(conn, plan, t.name, c)
                for v in {str(v) for _, x in about.rows for _, v, k in about.leaves(x) if k != "keep" and len(str(v)) >= 5}:
                    out.setdefault(v, f"{t.name}.{c}")
                continue
            values = Counter(str(v) for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(t.name)}")
                             if v not in (None, "") and not isinstance(v, bytes))
            for v, n in values.items():
                if len(v) >= 5 and (n == 1 or kind not in ("number", "text", "path", "mixed")):
                    out.setdefault(v, f"{t.name}.{c}")
    return out


def public_text(conn: sqlite3.Connection, plan: Plan) -> str:
    """Everything the copied tables say, which every visitor may read."""
    return "\n".join(str(v) for t in plan.tables.values() if not t.personal
                     for row in conn.execute(f"SELECT * FROM {_q(t.name)}") for v in row if v is not None)


def surviving_values(source: Path, twin: Path, plan: Plan) -> dict[str, str]:
    """Real private values still present ANYWHERE in the twin's file, including pages
    SQLite has freed. Must be empty. Values the public tables also contain are not
    counted: a help text naming a demo account has already told everybody."""
    conn = sqlite3.connect(source)
    try:
        public = public_text(conn, plan)
        values = {v: w for v, w in private_values(conn, plan).items() if v not in public}
    finally:
        conn.close()
    raw = twin.read_bytes()
    # integers are stored in binary, so they are compared through SQL instead
    check = sqlite3.connect(twin)
    try:
        for (sql,) in check.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"):
            raw = raw.replace(sql.encode(), b"")        # an account may be called like a column: `admin`
        numbers = {str(v) for t in plan.tables.values() if t.personal for c in t.columns
                   for (v,) in check.execute(f"SELECT {_q(c)} FROM {_q(t.name)}") if isinstance(v, int)}
        files = _files(source, plan).items() & _files(twin, plan).items()
    finally:
        check.close()
    return {v: where for v, where in values.items() if v.encode() in raw or (v.isdigit() and v in numbers)} | dict(files)


def _files(database: Path, plan: Plan) -> dict[str, str]:
    """digest -> "table.column" of every file kept in a private column."""
    conn = sqlite3.connect(database)
    try:
        return {_sha(v): f"{t.name}.{c}" for t in plan.tables.values() if t.personal for c, k in t.kinds.items() if k != "keep"
                for (v,) in conn.execute(f"SELECT {_q(c)} FROM {_q(t.name)}") if isinstance(v, bytes) and v}
    finally:
        conn.close()


def load_script(twin: Path, plan: Plan) -> str:
    """SQL that puts the twin's rows into a RUNNING copy of the application, for applications
    that rebuild their own database whenever they start. The shared tables too: Juice Shop
    draws the number of articles in stock at random, so after a capture every one of them
    had changed (2026-12-29)."""
    conn = sqlite3.connect(twin)
    try:
        lines = ["PRAGMA foreign_keys = OFF;", "BEGIN;"]
        for t in plan.tables.values():
            names = ", ".join(_q(c) for c in t.columns)
            lines.append(f"DELETE FROM {_q(t.name)};")
            quoted = ", ".join(f"quote({_q(c)})" for c in t.columns)
            lines += [f"INSERT INTO {_q(t.name)} ({names}) VALUES ({', '.join(row)});"
                      for row in conn.execute(f"SELECT {quoted} FROM {_q(t.name)}")]
        return "\n".join([*lines, "COMMIT;"]) + "\n"
    finally:
        conn.close()


#: What a value shown in part ends at.
_NOT_IN_MASKED = re.compile(r"[\s\"'<>,:]")
_KEY = re.compile(r'"\s*:')
_JWT = re.compile(r"\beyJ[\w-]+\.([\w-]+)\.[\w-]*")


class Own:
    """What one person may see of themselves, and how they prove who they are. A value is the real one,
    or (key, real) for a value somebody typed in after the twin was made.

    What stands for a typed value is drawn with the key. So only a new visitor may move the counter on: when every row of
    the database and every look at a request did, the stand-ins depended on other people's data (2026-12-29). A person in
    the database has a key of their own, and whatever is only put together for one answer has 0."""

    _next = 0

    def __init__(self, key: int | str | None = None) -> None:
        if key is None:
            Own._next += 1
        self.key = Own._next if key is None else key
        self.values: set = set()
        self.names: dict[str, str] = {}             # what they sign in with -> what the twin calls it
        self.passwords: dict[str, str] = {}         # stored form of the real one -> the twin's
        self.twin_password = ""
        self.salted = ""                            # the real one, where a password cannot be looked up
        self.refused: set[str] = set()              # tried and wrong, or every look would cost the slow function again
        self.said: dict[str, str] = {}              # passwords in the request being answered -> what the twin was told
        self.fresh: dict[str, str] = {}             # salted ones just typed, until adf/decoy/since.py has kept them
        self.ref = ""                               # whose this is, for that file
        self.numbers: dict[tuple[str, str], str] = {}       # (column, invented number) -> the real one: never of anybody but them
        self.mixes: dict[str, Own] = {}             # whose tables of shared words are theirs (adf/decoy/mixed.py) -> that person

    def take(self, other: Own) -> None:
        self.values |= other.values
        self.mixes |= other.mixes
        self.numbers |= other.numbers
        self.passwords |= other.passwords


class Overlay:
    """The one place where the real and the invented values meet.

    For a visitor inside the twin, every value is one of three things:

      * real and already SEEN by this visitor (their own email, a row they dumped before
        being caught): it stays real, in both directions, or it would change under them;
      * real and not seen: replaced by its fake, wherever it comes from. This matters for
        what the application keeps outside its database. Juice Shop holds product reviews,
        with their authors' emails, in memory;
      * fake: left alone, unless it stands for a value the visitor has seen.

    The proxy needs the real private values in memory to do this. It already carries
    every one of them in the traffic it forwards, but `decoy.twin_dir` is as sensitive as
    the application's own database and must be protected like it."""

    folder: Path                                    # set by load_overlay
    shape = staticmethod(_Faker.shape)

    def __init__(self, source: Path, twin: Path, plan: Plan, *, seed: int) -> None:
        real, fake = sqlite3.connect(source), sqlite3.connect(twin)
        try:
            public = public_text(real, plan)
            private = {v for v in private_values(real, plan) if v not in public}
            self._seed, self._domain = seed, _common_domain(real, plan)
            pairs: dict[str, str] = {}
            self._kinds: dict[str, str] = {}
            owners: dict[str, set[str]] = {}
            self._password: dict[str, str] = {}          # real hash -> decoy password
            self.honey: set[str] = set()
            #: Never "public", wherever the application shows them.
            self._secret: set[str] = set()
            #: What each account may see of itself.
            belongs = _owners(real, plan)
            self.mixed, self.round = Mixed(real, plan, belongs, seed), ""
            people: dict[object, Own] = {}

            def of(person: object) -> Own:
                return people.setdefault(person, Own(f"p{person}"))
            #: Private values only their owner's view translates, because they are short, or the
            #: public tables contain the same word: real -> invented.
            self._plain: dict[str, str] = {}
            self._kept: set[str] = set()            # shared by many, so it identifies nobody
            #: Files kept in the database, and files uploaded since: digest of the invented one -> (whose, digest of the real one).
            self.files: dict[str, tuple[object, str]] = {}
            self._in_json_kinds: dict[str, str] = {}        # names under which something private stands in a column with JSON
            #: What an account can be entered with instead of a password: the value of a column of tokens -> whose.
            self._entries: dict[str, Own] = {}
            for t in plan.tables.values():
                cols = [c for c, k in t.kinds.items() if k not in ("keep", "json")] if t.personal else []
                for c in [c for c, k in t.kinds.items() if k == "json"] if t.personal else ():
                    about, theirs = _Leaves(real, plan, t.name, c), dict(fake.execute(f"SELECT rowid, {_q(c)} FROM {_q(t.name)}"))
                    for rowid, x in about.rows:
                        invented_, whose = [], belongs.get(t.name, {}).get(rowid)
                        _each_leaf(_json_in(theirs.get(rowid)), lambda _, v, to=invented_: to.append(v))
                        for (name, a, k), b in zip(about.leaves(x), invented_, strict=False):
                            if k == "keep" or a == b:
                                continue
                            self._in_json_kinds.setdefault(name.lower(), "text" if k == "named" else k)
                            if k == "number":
                                of(whose).numbers[_plain(name), str(b)] = str(a)
                                continue
                            if k in ("password", "token", "card"):
                                self._secret.add(_in_json(a))
                            a, b, known = _in_json(a), _in_json(b), a in private
                            if known:
                                pairs.setdefault(a, b)
                                self._kinds.setdefault(a, "text" if k == "named" else k)
                                owners.setdefault(b, set()).add(a)
                            else:
                                self._plain.setdefault(a, b)
                            of(whose).values.add(a)
                if not cols:
                    continue
                select = f"SELECT rowid, {', '.join(map(_q, cols))} FROM {_q(t.name)}"
                belong = belongs.get(t.name, {})
                invented = {r[0]: r[1:] for r in fake.execute(select)}
                rows = real.execute(select).fetchall()
                often = [Counter(str(v) for v in column) for column in list(zip(*rows, strict=True))[1:]]
                for rowid, *values in rows:
                    person = belong.get(rowid)
                    for c, a, b, n in zip(cols, values, invented.get(rowid, ()), often, strict=False):
                        if isinstance(a, bytes) and isinstance(b, bytes):
                            self.files[_sha(b)] = of(person).key, _sha(a)
                            continue
                        if t.kinds[c] == "mixed" and self.mixed.has(c, a):
                            continue                    # everybody has a table for these
                        if t.kinds[c] == "token" and t.name == plan.identity and a:
                            self._entries[str(a)] = of(person)
                        if t.kinds[c] == "number" and person is not None and a not in (None, "") and str(a) != str(b):
                            of(person).numbers[_plain(c), str(b)] = str(a)
                            if isinstance(b, float) and b.is_integer():         # 85317.0 in the database is 85317 in most answers
                                of(person).numbers[_plain(c), str(int(b))] = str(int(a)) if float(a).is_integer() else str(a)
                        if t.kinds[c] in ("password", "token", "card"):
                            self._secret.add(_in_json(a))
                        if t.name == plan.identity and a and t.kinds[c] in ("email", "username"):
                            of(person).names[str(a)] = str(b)
                        if str(a) in private and str(a) != str(b):
                            a, b = _in_json(a), _in_json(b)
                            pairs.setdefault(a, b)
                            self._kinds.setdefault(a, t.kinds[c])
                            owners.setdefault(b, set()).add(a)
                            if t.kinds[c] != "password":
                                of(person).values.add(a)
                        elif str(a) == str(b) and (t.kinds[c] != "number" or n[str(a)] > 1):      # or a number that is the same by chance
                            self._kept.add(str(a))
                        elif a and t.kinds[c] not in ("password", "number", "path"):
                            self._plain.setdefault(str(a), str(b))
                            of(person).values.add(str(a))
                        if t.kinds[c] == "password" and t.name == plan.identity and a:
                            self._password[str(a)] = honey_password(seed, person)
                            self.honey.add(self._password[str(a)])
                            mine = of(person)
                            mine.values.add(str(a))
                            mine.twin_password = mine.passwords[str(a)] = self._password[str(a)]
                            mine.salted = str(a) if stored_password.is_salted(str(a)) else ""
        finally:
            real.close(), fake.close()
        self.plan = plan
        #: Table -> its columns that hold something private and can be read as text.
        self.replaced = {t.name: [c for c, k in t.kinds.items() if k not in ("keep", "password", "token", "card")] for t in plan.tables.values() if t.personal}
        self.fake_of = pairs
        # a fake standing for two real values cannot be turned back into either
        self.real_of = {b: next(iter(a)) for b, a in owners.items() if len(a) == 1 and b not in pairs}
        #: Never drawn for a typed value. Unlike `real_of` the same whatever the real values are.
        self._taken = {b for b, a in owners.items() if len(a) == 1}
        self._real = _any_of(pairs)
        self._both, self._invented = _any_of([*pairs, *self.real_of]), _any_of(self.real_of)
        self._fake = _any_of(b for b in self.real_of if len(b) >= 8)
        salted = [h for h in self._password if stored_password.is_salted(h)]
        #: Stored in a form this proxy cannot compute: nobody with one could be recognised.
        self.unreadable = sorted({h[:12] for h in salted if not stored_password.is_known(h)}
                                 | {h[:12] for h in self._password if _DIGEST.fullmatch(h) and len(h) not in _HASHES})
        self.any_salted, self._key = next(iter(salted), ""), secrets.token_bytes(16)
        #: How this application stores a password: names of digests, "" for as it is, and "salted" for one that was
        #: tried once and is remembered here under a digest of our own.
        self._algorithms = sorted({_HASHES[len(h)] if _DIGEST.fullmatch(h) else "" for h in self._password
                                   if h not in salted and (len(h) in _HASHES or not _DIGEST.fullmatch(h))}
                                  | ({"salted"} if salted else set()))
        #: Private values that are also the name of a column, and so of a field in many answers.
        self._words = {c for t in plan.tables.values() for c in t.columns} & pairs.keys()
        self.usernames = {a for a, k in self._kinds.items() if k == "username"}
        #: Columns that hold each value once only: the application tells everybody whether one is taken.
        self._once = {c.lower() for c in _unique_columns(source, plan)}
        self._stored: dict[str, tuple[int, str]] = {}           # typed in since, and accepted -> its key in `typed`
        self._accounts: dict[str, list[Own]] = {}
        #: Accounts, and new passwords of accounts, that exist in the decoy only: made by somebody caught.
        self._in_decoy: dict[str, list[Own]] = {}
        for person, own in people.items():
            own.ref = f"p{person}"
            own.mixes = {Mixed.ref(person): own}
            for name in own.names:
                self._accounts.setdefault(name, []).append(own)
        #: Does the twin answer everybody (own view), or only those who were caught?
        self.for_everybody = False
        #: Private values typed in since the copy was made: (who typed it, real) -> invented.
        self.typed: dict[tuple[int, str], str] = {}
        self._typed_fakes: set[str] = set()
        self._typed_kinds = self._in_json_kinds | self._not_used_yet(source, plan) | {
            c.lower(): "text" if k == "mixed" else k for t in plan.tables.values() if t.personal for c, k in t.kinds.items() if k not in ("keep", "number", "path", "json")}
        self._json_columns = {c.lower() for t in plan.tables.values() if t.personal for c, k in t.kinds.items() if k == "json"}

    def notice(self, seen: set[str], *texts: str) -> None:
        """Add the real values in `texts`, which this visitor sent to or got from the
        real application."""
        for text in texts:
            seen.update(self._real.findall(text))

    def notice_password(self, seen: set[str], body: str) -> None:
        """A login the real application accepted: this visitor knows that password."""
        for own, _, _, _, password in self.proof(body) if self.any_salted else ():
            self._password[self._quick(password)] = own.twin_password
        seen.update(h for v in _strings(body) for h in self._hashes(v) if h in self._password)

    # -- what one visitor may see, and what the twin may be told --

    def notice_public(self, public: Own, *texts: str) -> None:
        """Add what the site itself shows to a visitor nobody knows. A password, token or card
        number is never public, even where the application does show it to everybody."""
        self.notice(public.values, *texts)
        public.values.update(k for k in self.typed for text in texts for v in {k[1], _in_json(k[1])} if _bounded(v).search(text))
        public.values -= self._secret

    @staticmethod
    def _not_used_yet(source: Path, plan: Plan) -> dict[str, str]:
        """Columns for text in which nobody has written anything so far. The plan leaves them as they are, there being nothing to replace. But whoever is the
        first to describe a task writes something private, and it went to the twin word for word, for others to find (2026-12-29)."""
        with contextlib.closing(sqlite3.connect(source)) as conn:
            out = {}
            for t in plan.tables.values() if plan.tables else ():
                for c, kind in t.kinds.items() if t.personal else ():
                    if kind == "keep" and c != t.key and c not in t.refs and c not in _enumerated(conn, t.name) and not (_PLACE.match(c) or _REFERS.match(c) or _MOMENT.search(c) or _SETTING.search(c)) \
                            and re.match(r"TEXT|N?(VAR)?CHAR|CLOB|LONGTEXT|MEDIUMTEXT|STRING", t.columns[c]) and \
                            not conn.execute(f"SELECT 1 FROM {_q(t.name)} WHERE {_q(c)} IS NOT NULL AND {_q(c)} != '' LIMIT 1").fetchone():
                        out[c.lower()] = next((k for k, p in _BY_NAME if k != "keep" and p.search(c)), "text")
            return out

    def keys_of(self, value) -> set:
        """A value from the application's own database, as `Own.values` holds it: one that was there when the copy was made, or one typed since."""
        if value in (None, "") or isinstance(value, bytes):
            return set()
        if (x := _json_in(value)) is not None:
            leaves: list = []
            _each_leaf(x, lambda _, v: leaves.append(v))
            return set().union(*(self.keys_of(v) for v in leaves if isinstance(v, str)))
        v = str(value)
        out = {k for k in (_in_json(v), v) if k in self.fake_of or k in self._plain} | ({self._stored[v]} if v in self._stored else set())
        return out - self._secret

    def proven(self, body: str) -> Own | None:
        """Whose correct name and password is this? Decided here and not by the application, which
        an injection can talk into letting anybody in. Theirs, if the application agrees: the password
        may be an old one, or not enough."""
        return next((own for own, *_ in self.proof(body)), None)

    def proof(self, body: str, accounts: dict[str, list[Own]] | None = None):
        """(whose, field of the name, name, field of the password, password), for each way to read it. The two
        must stand in two fields: for an account called like its password, the name alone proved it (2026-12-29)."""
        said = [(n, str(v)) for n, v in _fields(body)]
        for i, (name_field, name) in enumerate(said):
            for own in (self._accounts if accounts is None else accounts).get(name, ()):
                for j, (field_, v) in enumerate(said):
                    if j != i and (any(h in own.passwords for h in self._hashes(v))
                                   or (self._kind_of_field(field_) == "password" and self._opens(own, v))):
                        yield own, name_field, name, field_, v

    def proven_in_decoy(self, body: str) -> Own | None:
        """The same for an account that only the decoy has."""
        return next((own for own, *_ in self.proof(body, self._in_decoy)), None)

    def made_in_decoy(self, account: Own | None, new: Own) -> None:
        """Somebody caught has joined, or changed the password of `account`, which is open to them. The real one stays as it is."""
        names = new.names or (account.names if account is not None else {})
        if not names or not new.passwords:
            return
        own = Own()
        own.names, own.passwords = dict(names), dict(new.passwords)
        own.values = new.values | (account.values if account is not None else set())
        own.twin_password = next(iter(new.passwords.values()))
        for name in names:
            self._in_decoy.setdefault(name, []).append(own)

    def _opens(self, own: Own, password: str) -> bool:
        """The slow way, once for each password."""
        quick = self._quick(password)
        if not own.salted or quick in own.refused:
            return False
        if stored_password.opens(own.salted, password):
            own.passwords[quick] = own.twin_password
            return True
        if len(own.refused) < 1000:
            own.refused.add(quick)
        return False

    def _quick(self, password: str) -> str:
        return hmac.new(self._key, nested.whole(password).encode(), hashlib.sha256).hexdigest()

    def recognise(self, body: str) -> None:
        """`proof`, for a thread of its own: everything slow in it is remembered. An unknown name takes as
        long as a wrong password, or the time would tell which names exist."""
        if self.any_salted and next(self.proof(body), None) is None and not any(s in self._accounts for s in _strings(body)):
            stored_password.opens(self.any_salted, "nobody")

    def named(self, *texts: str) -> Own:
        """The accounts whose name or address was typed here in full."""
        out = Own(0)
        for name in (v for text in texts for v in _strings(text)):
            for own in self._accounts.get(name, ()):
                out.names[name] = own.names[name]
        return out

    def taken(self, mine: list[Own], body: str) -> tuple[Own, set[tuple[str, str]]]:
        """Values typed into a field that allows each of them once, and somebody else already has. If the
        application refuses, the twin must too, or it holds a row more from then on. So for
        this one request the twin is told their counterparts. Returns them, and (field, value). Never where the
        application accepted: the counterpart is what stands in the other person's row."""
        out, given = Own(0), set()
        theirs_already = {k[1] if isinstance(k, tuple) else k for own in mine for k in (*own.values, *own.names)}
        for name, v in ((n, str(v)) for n, v in _fields(body) if n.lower() in self._once):
            theirs = v if v in self.fake_of else self._stored.get(v)
            if theirs is not None and v not in theirs_already:
                out.values.add(theirs)
                given.add((name, v))
        return out, given

    def file_into_twin(self, own: Own, name: str, content: bytes) -> tuple[str, bytes]:
        """A file this visitor uploads, as the twin gets it: another name of the same form, and other contents where the application can
        be expected to take them. A PDF or a table is read by it, so that one stays, and is kept from everybody else on the way out."""
        stem, dot, end = name.rpartition(".")
        said = self.typed.get((own.key, name))
        if said is None:
            for attempt in range(20):
                said = self.shape(_Faker(f"{self._seed}:{own.key}:{attempt}", "").rng("file", name), stem or end) + (dot + end if stem else "")
                if said != name and said not in self._typed_fakes:
                    break
            self._pair(own, name, said)
        plain = end.lower() in ("txt", "md", "log", name.lower()) and b"\0" not in content[:1000] and content.lstrip()[:1] not in (b"<", b"{", b"[", b"%")
        invented = invented_file(_Faker(f"{self._seed}:{own.key}", "").rng("file", _sha(content)), content) if content and (plain or _is_picture(content)) else content
        return said, invented

    def nobodys_file(self, content: bytes) -> bytes:
        """What a stranger gets for a file that every copy holds as it is."""
        return invented_file(_Faker(f"{self._seed}:nobody", "").rng("file", _sha(content)), content)

    def enters(self, token: str) -> Own | None:
        """Whose key for other programs is this? Only for a field declared to hold one (`decoy.key_fields`): the application
        lets anybody in who has it, so whoever has it is that person."""
        return self._entries.get(token)

    def can_enter(self, own: Own, token: str) -> None:
        self._entries[token] = own

    def _kind_of_field(self, name: str, value: object = "") -> str | None:
        """What a visitor types into a field of this name. A form need not call it what the
        database does: `password` may be stored in a column `pwd`."""
        kind = self._typed_kinds.get(name.lower()) or next((k for k, p in _FIELDS if p.search(name)), None)
        if kind is None and name.lower() in self._json_columns and isinstance(value, str) and _json_in(value) is None:
            kind = "text"               # nothing stops anybody from writing a plain sentence where the others have JSON (BAC-BENCH, 2026-12-30)
        # A code from an authenticator app is over in a minute, and a signed token was made by the
        # application itself: changed, neither would be accepted by the twin.
        return None if kind == "token" and _PASSING.fullmatch(str(value)) else kind

    def learn(self, own: Own, body: str, given: set[tuple[str, str]] = frozenset()) -> Own:
        """Invent a counterpart for every private value this visitor is now typing in, or the twin
        would hold the real one and show it to others. Which fields are private follows from the
        schema: a field is matched to a column by its name. Returns what was new in this request.

        The counterpart is this visitor's alone, even if another person typed or has the same value.
        Otherwise somebody could type a guess and see it appear in a stranger's row.

        `given`: (field, value) as the twin itself has just told them, such as the answer to a captcha."""
        new = Own(own.key)
        fields = [(self._kind_of_field(n, v), n, v) for n, v in _fields(body)]
        times = Counter(str(v) for kind, _, v in fields if kind is None)
        for kind, name, value in fields:
            v = str(value)
            if self.mixed.has(name, v):
                if not own.mixes:               # somebody new. `round`: after a restart the keys begin again
                    own.mixes[f"v{self.round}.{own.key}"] = own
                new.mixes = dict(own.mixes)
                continue
            if kind is None and times[v] == 2 and len(v) >= 5:
                kind = "password"               # asked for twice, to be sure: `new` and `repeat`
            if (name, v) in given or kind is None or not v.strip() or v in self._kept or {v, _in_json(v)} & own.values:
                continue
            if kind == "password":
                invented = self._unused(own.values | new.values, own.key, kind, v)
                for h, theirs in zip(self._hashes(v), self._hashes(invented), strict=True):
                    if h in own.passwords:
                        continue
                    if len(invented) >= 8 and not invented.isdigit():       # shorter, somebody else may type it by chance
                        self.honey.add(invented)
                    new.passwords[h] = invented
                    if h != self._quick(v):         # that one exists only here
                        self._pair(new, h, theirs)
                    else:
                        new.fresh[h] = v
            elif (own.key, v) not in self.typed:
                fake = self._unused(own.values | new.values, own.key, kind, value)
                if kind == "email" and _ORDINARY["email"].fullmatch(v):         # must not be somebody's already
                    n = int(hashlib.sha256(nested.whole(f"{own.key}:{v}").encode()).hexdigest()[:6], 16)
                    fake = fake.replace("@", f"{n}@")
                self._pair(new, v, fake)
                if kind in ("email", "username"):
                    new.names[v] = fake
                if kind == "username":
                    self.usernames.add(v)
        own.take(new)
        return new

    def _unused(self, values: set, key, kind: str, value: object) -> str:
        """An invented value that stands for nothing else this visitor knows, typed or stored: a town and
        a state that both became Carlton could not be told apart on the way back.

        What the application will refuse, the twin must refuse too, or they run apart for everybody. So a password or
        a name to sign in with keeps its length and the kind of every letter, and so does anything that is not
        an ordinary value of its kind: "not an address" must not become an address."""
        taken, fake = {self.typed.get(k) or self.fake_of.get(k) for k in values}, ""
        for attempt in range(20):
            faker = _Faker(f"{self._seed}:{key}:{attempt}", self._domain)
            if (_ORDINARY[kind].fullmatch(str(value)) if kind in _ORDINARY else 2 < len(str(value)) < 60):
                fake = str(faker.value(kind, value, None, 0, 0))
            else:
                fake = faker.shape(faker.rng(kind, value), str(value))
            if fake not in taken and fake != str(value) and fake not in self._typed_fakes and fake not in self._taken:
                return fake
        if kind == "password":
            return honey_password(self._seed, _number(f"{key}:{value}"))
        return f"{fake} {len(taken)}"

    def as_typed(self, own: Own, known: Own, *texts: str, leave: frozenset[str] = frozenset()) -> None:
        """A stranger's real value in a request stays what the visitor typed, for them, and the twin gets
        something that stands for nobody. Sent on as it was, it came back as its invented
        counterpart: type an administrator's address into any form, and see which row is theirs
        and that this is a decoy (2026-12-29)."""
        mine = known.values | known.names.keys() | {k[1] for k in known.values if isinstance(k, tuple)}
        # as written, and as the application will read it: a letter may be escaped
        for v in {v for text in texts for t in (text, *_strings(text)) for v in self._real.findall(_both_ways(t))}:
            if v not in mine and v not in leave:
                kind = self._kinds[v]
                fake = self._unused(known.values | own.values, f"{own.key}:typed", kind, v)
                n = int(hashlib.sha256(nested.whole(f"{own.key}:{v}").encode()).hexdigest()[:6], 16)
                self._pair(own, v, fake.replace("@", f"{n}@"))

    def holds_real(self, known: Own, answer: str, *sent: str) -> bool:
        """Does the twin's answer hold a real private value that this visitor neither may know nor has just sent? Then somebody typed
        it earlier, or the application keeps it outside its database. For the operator's log: no visitor may notice."""
        said = {v for text in sent for v in self._real.findall(_both_ways(text))}
        return not set(self._real.findall(answer)) <= known.values | said | self._words

    def seen_before(self, seen: set[str], own: Own) -> Own:
        """What a visitor may see who was moved here after reading the real application."""
        out = Own(own.key)
        out.take(own)
        out.values |= seen
        out.passwords |= {h: self._password[h] for h in seen if h in self._password}
        return out

    def _pair(self, own: Own, real: str, invented: str) -> None:
        self.typed[own.key, real] = invented
        self._typed_fakes.add(invented)
        own.values.add((own.key, real))

    def accepted(self, own: Own | None, new: Own, *, by_twin: bool) -> None:
        """The application took these values. `own` is the account signed in, if any. If they are a
        new account, a new name or a new password, their owner can prove who they are from now on."""
        for k in new.values:
            if isinstance(k, tuple):
                self._stored.setdefault(k[1], k)
        if own is None and new.names and new.passwords:                 # somebody joins
            for name in new.names:
                self._accounts.setdefault(name, []).append(new)
            new.twin_password = next(iter(new.passwords.values()))
            return
        if own is None:
            return
        for name, invented in new.names.items():
            if name not in own.names:
                own.names[name] = invented
                self._accounts.setdefault(name, []).append(own)
        for h, invented in new.passwords.items():
            # the twin cannot check everything the application can, for example the answer to a
            # security question: then its password for this account stays the one it was
            own.passwords[h] = invented if by_twin else own.twin_password
            own.twin_password = own.passwords[h]

    def declare(self, field_: str, kind: str) -> None:
        """What is typed into a field of this name is private, and of this kind."""
        if kind not in {k for k, _ in _BY_NAME} - {"keep"} | {"text"}:
            raise ValueError(f"decoy.private_fields: {field_}:{kind} is not a kind of value")
        self._typed_kinds[field_.lower()] = kind

    # -- for adf/decoy/since.py --

    def people(self) -> list[Own]:
        return [own for same in self._accounts.values() for own in same]

    @staticmethod
    def somebody(ref: str) -> Own:
        own = Own(ref)
        own.ref = ref
        return own

    def typed_before(self, by: Own, pairs: list, names: dict, passwords: dict, usernames: set[str]) -> Own:
        """What `learn` returned for a request before the restart."""
        new = Own(by.key)
        for real, invented in pairs:
            self._pair(new, real, invented)
        new.names, new.passwords = dict(names), dict(passwords)
        self.usernames |= usernames
        self.honey.update(p for p in passwords.values() if len(p) >= 8 and not p.isdigit())
        by.take(new)
        return new

    def account(self, name: str) -> Own | None:
        return next(iter(self._accounts.get(name, ())), None)

    def _is_a_name(self, word: str, known: Own) -> bool:
        """Is somebody called so? With own view: is this visitor, for the answer would tell them about anybody else."""
        return word in self.usernames and (not self.for_everybody or word in known.names)

    def names_in_address(self, path: str, known: Own) -> frozenset[str]:
        """Parts of an address that somebody is also called. `/admin/` is a page of most applications and `admin` an
        account of many: only a page declared to be about the person named in it is translated there."""
        return frozenset(p for p in path.split("/") if self._is_a_name(p, known))

    def shown_of(self, name: str, public: Own) -> Own:
        """What the site shows to anybody of the person called `name`."""
        out = Own(0)
        for own in self._accounts.get(name, ()):
            out.values |= own.values & public.values
        return out

    def _pairs(self, known: Own) -> list[tuple[str, str]]:
        """(real, invented) as the words themselves, the longest first."""
        out = [(k[1], self.typed[k]) if isinstance(k, tuple) else (k, self.fake_of.get(k) or self._plain.get(k, ""))
               for k in known.values]
        out = [(_out_of_json(a), _out_of_json(b)) if a in self.fake_of else (a, b) for a, b in out]
        return sorted((p for p in out if p[1]), key=lambda p: (-len(p[0]), p))

    def into_twin(self, known: Own, value: str, field: str = "", leave: frozenset[str] = frozenset()) -> str:
        """One value from this visitor, as the twin must read it, except the words in `leave`. Somebody
        whose name is also their password is understood by the field it stands in."""
        password = next((known.passwords[h] for h in self._hashes(value) if h in known.passwords), None)
        if password and (value not in known.names or self._kind_of_field(field) == "password"):
            known.said[value] = password
            return password
        if value in known.names:
            return known.names[value]
        if known.mixes and self.mixed.has(field, value):
            return self.mixed.table(field, list(known.mixes)[-1])[value]        # the account they signed in to last
        return _swap(value, [(real, invented) for real, invented in self._pairs(known) if real in value and real not in leave])

    def fields_into_twin(self, known: Own, fields: str) -> str:
        """A query string or a form, field by field. Everything else in it stays letter by letter, and what is changed is
        written in the same way: an error page repeats the whole address, and the visitor knows what they sent."""
        out = []
        for piece in fields.split("&"):
            name, named, raw = piece.partition("=") if "=" in piece else ("", "", piece)
            value = urllib.parse.unquote_plus(raw)
            fake = value if not named and self._is_a_name(value, known) else self.into_twin(known, value, urllib.parse.unquote_plus(name))
            out.append(piece if fake == value else name + named + _quoted_like(raw, fake))
        return "&".join(out)

    def body_into_twin(self, known: Own, body: str) -> str:
        """A body, value by value, so that no way of writing a value (an escaped letter, a plus for a
        space, a number) lets the real one through."""
        try:
            sent = nested.loads(body)
        except ValueError:
            if xml_body.is_xml(body):
                return xml_body.rewritten(body, lambda name, value: self.into_twin(known, value, name))
            return self.fields_into_twin(known, body) if "=" in body else self.into_twin(known, body)

        def one(x, field=""):
            if isinstance(x, dict):
                return {k: one(v, k) for k, v in x.items()}
            if isinstance(x, list):
                return [one(v, field) for v in x]
            if isinstance(x, str):
                return self.into_twin(known, x, field)
            if isinstance(x, int) and not isinstance(x, bool):
                fake = self.into_twin(known, str(x), field)
                return int(fake) if fake.isdigit() else x
            return x
        return json.dumps(one(sent), ensure_ascii=False)

    def for_owner(self, known: Own, text: str, kind: str = "application/json", hide: bool = True) -> str:
        """A response from the twin, as this visitor must see it: `for_visitor`, and also values typed
        in since the copy was made, values shown in part (************0601), and the plain digest of
        an address, which picks its picture on Gravatar. Everything here is computed from the
        twin's answer and from what this visitor may know, never from the real answer.

        `hide`: replace a real value of somebody else, should the twin's answer hold one. That makes the answer depend on
        whether a text IS somebody's: `substr('a guess', 1, 5)` told a right guess from a wrong one (2026-12-29).
        So own view does it only where a page is declared to need it.

        `kind`: the content type. The twin holds "Ines Duarte" where somebody typed `<img onerror=...>`, so the
        application had nothing to escape: written into a web page as it is, it would run (2026-12-29)."""
        write = _writer(kind)
        nought = bool(known.numbers) and "json" in kind and _POINT_NOUGHT.search(text)     # does this program write 7.0, or 7?
        if known.mixes and self.mixed.words and "json" in kind:
            text = self.mixed.put_back(text, {ref: self._stands_for(own) for ref, own in reversed(known.mixes.items())}, self._strange)
        pairs = [*known.said.items(), *self._pairs(known)]      # an error page repeats the address, password and all
        back = [(write(invented), write(real)) for real, invented in pairs
                if self.real_of.get(_in_json(invented)) != _in_json(real) or _in_json(real) not in known.values]
        if "%" in text or "+" in text:
            back += [(write(quoted), write(as_in(real))) for real, invented in pairs for as_in in _IN_ADDRESSES
                     if (quoted := as_in(invented)) != invented]
        mails = [(real, invented) for real, invented in pairs if "@" in real]
        # a few digests are found faster by themselves than by a pattern for any digest, which costs a long page 0.6 ms
        for real, invented in mails if len(mails) < 50 or self._holds_a_digest(text) else ():
            back += [tuple(hashlib.new(a, nested.whole(v).encode()).hexdigest() for v in (invented, real)) for a in ("md5", "sha256")]
        text = self.for_visitor(known.values, text, write, [(a, b) for a, b in back if a in text], hide)

        def unmask(hidden: str) -> str:
            mine = (_same_mask(hidden, invented, real) for real, invented in pairs)
            # what the application keeps outside its database is real in the twin too, also when shown in part
            other = (_same_mask(hidden, real, invented) for real, invented in self.fake_of.items() if hide and real not in known.values)
            return next((r for r in (*mine, *other) if r), hidden) if len(hidden.replace("*", "")) > 3 else hidden
        text = each_masked(text, unmask)
        if known.numbers and "json" in kind:        # a number is told by the name of its field: alone it could stand for anything
            whole = (lambda v: v) if nought else (lambda v: v.removesuffix(".0"))
            text = _NUMBER_IN_JSON.sub(lambda m: f'"{m[1]}"{m[2]}{whole(known.numbers.get((_plain(m[1]), m[3]), m[3]))}', text)
        return text

    def _stands_for(self, own: Own) -> set[str]:
        """Every text that stands for something of this person in the twin."""
        return {invented for _, invented in self._pairs(own)} | set(own.names.values())

    def _strange(self, texts: set[str]) -> bool:
        return not (texts.isdisjoint(self.real_of) and texts.isdisjoint(self._typed_fakes) and texts.isdisjoint(self.fake_of))

    @staticmethod
    def _holds_a_digest(text: str) -> bool:
        return re.search(r"\b(?:[0-9a-f]{32}|[0-9a-f]{64})\b", text) is not None

    def speaks_only_of(self, known: Own, token: str) -> bool:
        """Does a signed token hold nobody's private data but this visitor's? Nobody's: neither of the
        people in the copied database nor of those who joined since."""
        mine = known.values | known.names.keys() | {k[1] for k in known.values if isinstance(k, tuple)}
        for payload in _JWT.findall(token):
            try:
                text = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8", "replace")
            except ValueError:
                return False
            if set(self._real.findall(text)) - known.values or {s for s in _strings(text) if s in self._accounts} - mine:
                return False
        return True

    @staticmethod
    def is_about(own: Own, token: str) -> bool:
        """Does a signed token name this account?"""
        said = {s for payload in _JWT.findall(token)
                for s in _strings(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8", "replace"))}
        return not said.isdisjoint(own.names)

    def _hashes(self, value: str) -> list[str]:
        """A password in every form this application stores one in."""
        return [value if not a else self._quick(value) if a == "salted" else hashlib.new(a, nested.whole(value).encode()).hexdigest()
                for a in self._algorithms]

    def for_visitor(self, seen: set[str], text: str, write=None, typed: list[tuple[str, str]] = (), hide: bool = True) -> str:
        """A response from the twin, as this visitor must see it. `write`: how this kind of page writes a word.
        `typed`: (what stands there, what to write) for the values this visitor has typed.

        Both kinds in one pass, and the longer word counts: "Carlton" may stand for their town and "Carlton 15" for
        something they typed. One after the other, the first replaced half of the second (2026-12-29)."""
        write, both = write or _in_json, self._both if hide else self._invented
        def one(m: re.Match) -> str:
            v = m.group(0)
            if v in self._words and text[m.start() - 1:m.start()] == '"' and _KEY.match(text, m.end()):
                return v                        # the name of a field, not a person
            if v in self.fake_of:
                return v if v in seen else self.fake_of[v]
            return write(_out_of_json(self.real_of[v])) if self.real_of[v] in seen else v
        if not typed:
            return both.sub(one, text)
        new = dict(reversed(typed))                 # the first of two with the same text counts
        ways, out, at = _any_way(new), [], 0
        mine, stored = ways.search(text), both.search(text)
        while mine or stored:
            # the first in the text, then the longer; what was typed goes before what is stored
            m = min((x for x in (mine, stored) if x), key=lambda x: (x.start(), -x.end()))
            out += text[at:m.start()], new[m[0]] if m is mine else one(m)
            at = m.end()
            mine = ways.search(text, at) if mine and mine.start() < at else mine
            stored = both.search(text, at) if stored and stored.start() < at else stored
        return "".join(out) + text[at:]

    def issued_by_twin(self, token: str) -> bool:
        """Is this a signed token whose contents exist only in the twin? Both copies of
        the application sign with the same key, or a session could not survive the move,
        so without this check an administrator token won in the decoy would be good on
        the real site."""
        for payload in _JWT.findall(token):
            try:
                text = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8", "replace")
            except ValueError:
                continue
            if self._fake.search(text) or self._typed_fakes.intersection(_strings(text)):
                return True
        return False

    def carries_honey(self, body: str) -> bool:
        """A password that could only have been cracked from the twin's own table."""
        return any(v in self.honey for v in _strings(body))


def _unique_together(conn: sqlite3.Connection, table: str) -> set[str]:
    """Columns that must be unique only together with others: a tag may exist once for each person."""
    groups = [[c for _, _, c in conn.execute(f"PRAGMA index_info({_q(index)})")]
              for _, index, unique, *_ in conn.execute(f"PRAGMA index_list({_q(table)})").fetchall() if unique]
    return {c for g in groups if len(g) > 1 for c in g}


def _unique_columns(database: Path, plan: Plan) -> set[str]:
    conn = sqlite3.connect(database)
    try:
        out = set()
        for t in plan.tables.values():
            for _, index, unique, *_ in conn.execute(f"PRAGMA index_list({_q(t.name)})").fetchall() if t.personal else ():
                cols = [c for _, _, c in conn.execute(f"PRAGMA index_info({_q(index)})")]
                if unique and len(cols) == 1 and t.kinds.get(cols[0], "keep") != "keep":
                    out.add(cols[0])
        return out
    finally:
        conn.close()


def _owners(conn: sqlite3.Connection, plan: Plan) -> dict[str, dict]:
    """table -> {rowid: account it belongs to}, following references as far as they go."""
    out: dict[str, dict] = {}
    by_key: dict[str, dict] = {}
    waiting = [t for t in plan.tables.values() if t.personal]
    shared = {t.name for t in waiting if t.members}
    while waiting:
        for t in [t for t in waiting if t.members]:             # whoever stands there first stands for all of them
            table, who, what = re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups()
            by_key[t.name] = {}
            for person, thing in conn.execute(f"SELECT {_q(who)}, {_q(what)} FROM {_q(table)} ORDER BY rowid"):
                by_key[t.name].setdefault(thing, person)
            out[t.name] = {rowid: by_key[t.name].get(key) for rowid, key in conn.execute(f"SELECT rowid, {_q(t.key)} FROM {_q(t.name)}")}
            waiting.remove(t)
        ready = [t for t in waiting if t.name == plan.identity or any(to in out for to in t.refs.values())]
        if not ready:
            break
        for t in ready:
            waiting.remove(t)
            # straight to the account if the table says so, otherwise through another table
            ref = None if t.name == plan.identity else (
                next((c for c, to in t.refs.items() if to == plan.identity), None)
                or next((c for c, to in t.refs.items() if to in shared), None)
                or next(c for c, to in t.refs.items() if to in out))
            rows = conn.execute(f"SELECT rowid, {_q(t.key)}, {_q(ref or t.key)} FROM {_q(t.name)}").fetchall()
            to = t.refs[ref] if ref else ""
            person = lambda v, to=to: v if to in ("", plan.identity) else by_key[to].get(v)
            out[t.name] = {rowid: person(v) for rowid, _, v in rows}
            by_key[t.name] = {key: person(v) for _, key, v in rows}
    return out


def _fields(body: str) -> list[tuple[str, object]]:
    """Every (name, value) in a body: JSON, XML or a form."""
    try:
        todo, out = [("", nested.loads(body))], []
    except ValueError:
        return xml_body.fields(body) if xml_body.is_xml(body) else list(urllib.parse.parse_qsl(body))
    while todo:
        name, x = todo.pop()
        if isinstance(x, dict):
            todo += x.items()
        elif isinstance(x, list):
            todo += [(name, v) for v in x]
        elif isinstance(x, (str, int)) and not isinstance(x, bool):
            out.append((name, x))
    return out


def each_masked(text: str, change) -> str:
    """`change` for every value shown in part: stars, and what the application lets through. It goes from star to star. One pattern
    for the whole word was tried from every letter of a long page, and the decoy was 36% slower for it (2026-12-29)."""
    out, at, star = [], 0, text.find("*")
    while star >= 0:
        start = star
        while start > at and not _NOT_IN_MASKED.match(text[start - 1]):
            start -= 1
        after = _NOT_IN_MASKED.search(text, star)
        end = after.start() if after else len(text)
        if end - start >= 5:
            out += text[at:start], change(text[start:end])
            at = end
        star = text.find("*", end)
    return "".join(out) + text[at:] if out else text


def _same_mask(hidden: str, invented: str, real: str) -> str | None:
    """`hidden` shows `invented` with stars in some places: `real`, shown the same way."""
    if len(hidden) != len(invented) or any(h not in ("*", f) for h, f in zip(hidden, invented, strict=True)):
        return None
    starred = {f.lower() for h, f in zip(hidden, invented, strict=True) if h == "*" and f != "*"}
    shown = {f.lower() for h, f in zip(hidden, invented, strict=True) if h != "*"}
    if starred and not starred & shown and len(shown) > 4:              # certain letters are hidden, wherever they are
        if starred <= set("aeiou"):
            starred = set("aeiou")
        return "".join("*" if r.lower() in starred else r for r in real)
    if len(real) != len(hidden):
        return None
    return "".join("*" if h == "*" else r for h, r in zip(hidden, real, strict=True))


_POINT_NOUGHT = re.compile(r":\s*-?\d+\.0\s*[,}\]]")
_NUMBER_IN_JSON = re.compile(r'"(\w+)"(\s*:\s*)(-?\d+(?:\.\d+)?)(?=\s*[,}\]])')


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _number(value: str) -> int:
    return int(hashlib.sha256(nested.whole(value).encode()).hexdigest()[:7], 16)


def _in_json(value) -> str:
    return json.dumps(str(value), ensure_ascii=False)[1:-1]


def _out_of_json(text: str) -> str:
    return json.loads(f'"{text}"') if "\\" in text else text


def _both_ways(text: str) -> str:
    """Stored values are kept as JSON writes them: a text with a quote in it is given in both ways."""
    return text + "\n" + text.replace("\\", "\\\\").replace('"', '\\"') if '"' in text or "\\" in text else text


def words_of(page) -> str:
    """A page in which stored values can be found, whatever the page does to a quote or an ampersand."""
    kind = page.headers.get("content-type", "").lower()
    return page.text if "json" in kind else _both_ways(html.unescape(page.text) if "html" in kind or "xml" in kind else page.text)


def _in_html(value) -> str:
    return html.escape(str(value)).replace("&#x27;", "&#39;")


def _writer(kind: str):
    """How a page of this content type writes a word, so that the word stays a word."""
    kind = kind.lower()
    if "json" in kind or "javascript" in kind:
        return _in_json
    if "uri" in kind:                           # a header: a line break in it would start another one
        return lambda v: urllib.parse.quote(str(v), safe="@:/?=,;!$'()*")
    if kind.startswith("text/") and not any(x in kind for x in ("html", "xml")):
        return str
    return _in_html                             # also where the application names no type, and a browser guesses


#: The ways to write a value inside an address, by Python, PHP, a browser and by hand.
_IN_ADDRESSES = [lambda v, how=how, safe=safe: how(nested.whole(str(v)), safe=safe) for how in (urllib.parse.quote_plus, urllib.parse.quote)
                 for safe in ("", "@", "!'()*")]


def _quoted_like(raw: str, value: str) -> str:
    """`value` for an address, with those signs left as they are that `raw` leaves."""
    left = "".join(c for c in set(raw) if not c.isalnum() and c not in "%+")
    return (urllib.parse.quote if "%20" in raw else urllib.parse.quote_plus)(nested.whole(value), safe=left)


def _bounded(value: str) -> re.Pattern:
    return re.compile(r"(?<![^\W_])" + re.escape(value) + r"(?![^\W_])")


def _swap(text: str, pairs: list[tuple[str, str]]) -> str:
    """Every first by its second, in one pass: one after the other, a piece of what was just put in could
    be replaced again."""
    new = dict(reversed(pairs))                 # the first of two with the same text counts
    return _any_way(new).sub(lambda m: new[m.group(0)], text) if new else text


def _any_way(words) -> re.Pattern:
    """Any of these few words where it stands alone, the longest first."""
    ways = "|".join(map(re.escape, sorted(words, key=lambda v: (-len(v), v))))
    # `%2Fname`: the F belongs to the sign before the name
    return re.compile(rf"(?:(?<![^\W_])|(?<=%[0-9A-Fa-f]{{2}}))(?:{ways})(?![^\W_])")


def _any_of(values) -> re.Pattern:
    """One pattern for all of them, the longest first. Written as a tree of shared beginnings:
    listed one after the other, every value was tried at every character, and a long page took
    a caught visitor noticeably longer (tools/timing_equivalence.py)."""
    root: dict = {}
    for word in set(values) - {""}:
        node = root
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def tree(node: dict) -> str:
        start = ""
        while len(node) == 1 and "" not in node:        # one way on: no recursion for long values
            (ch, node), = node.items()
            start += re.escape(ch)
        ways = [re.escape(ch) + tree(after) for ch, after in sorted(node.items()) if ch]
        if not ways:
            return start
        return f"{start}(?:{'|'.join(ways)})" + ("?" if "" in node else "")

    # an empty pattern would match everywhere; this matches nowhere
    return re.compile(r"(?<![^\W_])(?:" + tree(root) + r")(?![^\W_])" if root else r"(?!)")


def _strings(body: str) -> list[str]:
    """Every string value in a body: JSON, XML or a form."""
    try:
        todo, out = [nested.loads(body)], []
    except ValueError:
        return [v for _, v in (xml_body.fields(body) if xml_body.is_xml(body) else urllib.parse.parse_qsl(body))]
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            todo += x.values()
        elif isinstance(x, list):
            todo += x
        elif isinstance(x, str):
            out.append(x)
    return out


def prepare(source: Path, folder: Path, *, seed: int, overrides: dict[str, str] | None = None) -> Plan:
    """Fill `folder` with everything the proxy and a second copy of the app need."""
    folder.mkdir(parents=True, exist_ok=True)
    since.forget(folder)
    folder.chmod(0o700)                 # it will hold the real private data
    if source.resolve() != (folder / "source.sqlite").resolve():
        shutil.copyfile(source, folder / "source.sqlite")
    plan = build_twin(folder / "source.sqlite", folder / "twin.sqlite", seed=seed, overrides=overrides)
    plan.save(folder / "plan.json")
    (folder / "load.sql").write_text(load_script(folder / "twin.sqlite", plan), encoding="utf-8")
    (folder / _MADE).write_text(_state_of(folder), encoding="utf-8")
    (folder / _SEED).write_text(f"{seed}\n", encoding="utf-8")
    return plan


#: What both files were when the twin was made.
_MADE = "made.txt"
#: What the invented passwords were drawn from. With another one nobody could be signed in on the twin.
_SEED = "seed.txt"


def _state_of(folder: Path) -> str:
    return "".join(f"{hashlib.sha256((folder / name).read_bytes()).hexdigest()}  {name}\n" for name in ("source.sqlite", "twin.sqlite"))


def load_overlay(folder: Path, *, seed: int) -> Overlay:
    if (folder / _SEED).exists() and (made_with := (folder / _SEED).read_text(encoding="utf-8").strip()) != str(seed):
        raise ValueError(f"{folder}: this twin was made with the seed {made_with}, and the proxy runs with {seed}: its passwords would not open the twin")
    if (folder / _MADE).exists() and (folder / _MADE).read_text(encoding="utf-8") != _state_of(folder):
        raise ValueError(f"{folder}: source.sqlite or twin.sqlite has changed since the twin was made. The proxy pairs real and invented "
                         "values from them, so no application may run on these files: give the second copy load.sql, or a copy of twin.sqlite")
    out = Overlay(folder / "source.sqlite", folder / "twin.sqlite", Plan.load(folder / "plan.json"), seed=seed)
    out.folder = folder
    return out
