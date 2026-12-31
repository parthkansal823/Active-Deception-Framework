"""
Locks: a hole that is known is closed in front of the application (semester 8; made by adf/protect/lock.py, off by default)

`practise` finds out that whoever is signed in can change any entry by its number. Repairing the program takes days. Until then the proxy can ask what the program forgets to ask: whose is it?
A lock is one place in one kind of request, and the table in which the thing named there stands:

    PUT /api/v1/maintenance/*      the last part of the address      maintenance_entries.id

The owner is looked up in the application's own database, over as many tables as it takes. If it is somebody else's, the application is asked for a thing that does not exist, and says in its
own words that there is none. What was asked for is put back into these words. Every other request goes through as it came, so nobody else notices anything, and no copy of the site is needed.

Holes that have nothing to do with an owner get a lock of another kind:
    text        what is typed here becomes a part of a command to the database. Quotes arrive as typographic ones, which end nothing there, and a place for a number gets its digits
    field       nobody who is honest sends this field (`admin`), so it does not arrive
    page        a page that gives everybody away and that nobody opens is not there
    signed      this page is there only for somebody who has signed in

What a lock does not do: it knows one hole each, so it closes what practice has found and nothing more. Those who run the site, those who have been let
into something, and somebody of the same household are not in its way. Of a session that began before the proxy, nobody knows whose it is: it is let through and written down, or taken for a stranger's where the hole is open to strangers.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import random
import re
import sqlite3
import threading
import time
import urllib.parse
import uuid
from collections import OrderedDict
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from adf.decoy import let_in
from adf.decoy import twin as twins
from adf.decoy.twin import Plan, _Faker, _q
from adf.proxy.trial import _pattern, _ranks, _says_staff, ways

_MOST = 20_000
_ANY = "*"


@dataclass(frozen=True)
class Lock:
    method: str
    route: str                      # /api/v1/items/*/maintenance, in small letters
    where: str                      # path, query, form or json
    name: str                       # of the field, or the number of the part of the address
    table: str
    column: str
    signed: bool = True             # the hole is open to somebody who is signed in
    guest: bool = False             # and to somebody who is not
    kind: str = "owner"             # or text, digits, field, page, signed
    how: str = field(default="", compare=False)

    def __str__(self) -> str:
        if self.kind in ("page", "signed"):
            return f"{self.method} {self.route}: {'there is no such page' if self.kind == 'page' else 'only for those who have signed in'}"
        place = f"part {self.name} of the address" if self.where == "path" else f"`{self.name}` in the {'question' if self.where == 'query' else 'body'}"
        says = {"owner": f"must be one's own ({self.table}.{self.column})", "text": "is text and no command", "digits": "is a number", "field": "does not arrive"}
        return f"{self.method} {self.route}: {place} {says[self.kind]}"


def parts(path: str) -> list[str]:
    """/A//b%2D1/ is /a/b-1 for many a server."""
    return [p for p in urllib.parse.unquote(path).split("/") if p]


def fits(route: str, path: str) -> bool:
    a, b = parts(route), parts(path)
    return len(a) == len(b) and all(x == _ANY or x == y.lower() for x, y in zip(a, b, strict=True))


class Whose:
    """To whom does a thing belong, and is that somebody else? `db` has `execute` as sqlite3 has it."""

    def __init__(self, db, plan: Plan, *, staff: str = "", members: str = "") -> None:
        self.db, self.plan, self.way = db, plan, ways(plan)
        self._ranks, self._staff = _ranks(plan), _pattern(staff, plan)
        self._members = let_in.rules(members, plan)
        self._shared = [re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups() for t in plan.tables.values() if t.members]

    def _one(self, columns: list[str], table: str, column: str, value: object):
        return self.db.execute(f"SELECT {', '.join(f'CAST({_q(c)} AS TEXT)' for c in columns)} FROM {_q(table)} WHERE CAST({_q(column)} AS TEXT) = ?", (str(value),)).fetchone()

    def row(self, table: str, column: str, value: object) -> dict[str, str] | None:
        """The row this value names. An application takes 07 and an identifier in capitals for the same thing, so they are tried as well."""
        t, said = self.plan.tables[table], str(value).strip()
        for text in dict.fromkeys([str(value), said, said.lower(), *([str(int(said))] if re.fullmatch(r"\+?\d{1,18}", said) else []), *([said.partition(".")[0]] if re.fullmatch(r"\d+\.0*", said) else [])]):
            columns = list(dict.fromkeys([t.key, *t.refs]))
            if (found := self._one(columns, table, column, text)) is not None:
                return dict(zip(columns, found, strict=True))
        return None

    def owner(self, table: str, row: dict[str, str]) -> str | None:
        for _ in range(12):
            if table == self.plan.identity:
                return row.get(self.plan.tables[table].key)
            if table not in self.way:
                return None
            column, to = self.way[table]
            if not column:                                  # a household: the first of its members stands for all
                _, who, what = re.match(r"(\w+)\.(\w+)>(\w+)", to).groups()
                found = self.db.execute(f"SELECT CAST({_q(who)} AS TEXT) FROM {_q(to.partition('.')[0])} WHERE CAST({_q(what)} AS TEXT) = ? ORDER BY 1 LIMIT 1", (row.get(self.plan.tables[table].key),)).fetchone()
                return found and found[0]
            if (key := row.get(column)) is None or to == self.plan.identity:
                return key
            there = self.plan.tables[to]
            columns = list(dict.fromkeys([there.key, *there.refs]))
            if (found := self._one(columns, to, there.key, key)) is None:
                return None
            table, row = to, dict(zip(columns, found, strict=True))
        return None

    def with_whom(self, person: str) -> set[str]:
        """Everybody of the households this person is in, and they themselves."""
        out = {person}
        for table, who, what in self._shared:
            out |= {k for (k,) in self.db.execute(f"SELECT DISTINCT CAST(a.{_q(who)} AS TEXT) FROM {_q(table)} a JOIN {_q(table)} b ON a.{_q(what)} = b.{_q(what)} WHERE CAST(b.{_q(who)} AS TEXT) = ?", (person,)).fetchall()}
        return out

    def runs_the_site(self, person: str) -> bool:
        row = self._one(self._ranks, self.plan.identity, self.plan.tables[self.plan.identity].key, person) if self._ranks else None
        return any(_says_staff(c, v, self._staff) for c, v in zip(self._ranks, row or (), strict=False))

    def _let_in(self, table: str, column: str, value: object, person: str) -> bool:
        if not self._members:
            return False
        key = self.plan.tables[self.plan.identity].key
        me = self.db.execute(f"SELECT {_q(key)} FROM {_q(self.plan.identity)} WHERE CAST({_q(key)} AS TEXT) = ?", (person,)).fetchone()
        opened = {r for (t, _), rows in let_in.rows(self.db, self.plan, self._members, me[0]).items() if t == table for r in rows} if me else set()
        return bool(opened) and any(r in opened for (r,) in self.db.execute(f"SELECT rowid FROM {_q(table)} WHERE CAST({_q(column)} AS TEXT) = ?", (str(value),)).fetchall())

    def somebody_elses(self, table: str, column: str, value: object, person: str | None) -> bool:
        if (row := self.row(table, column, value)) is None or (owner := self.owner(table, row)) is None:
            return False                                    # it is not there, or nobody's
        if person is None:
            return True
        return owner not in self.with_whom(person) and not self.runs_the_site(person) and not self._let_in(table, column, value, person)

    def person(self, name: str) -> str | None:
        """The key of whoever signs in with this."""
        who = self.plan.tables[self.plan.identity]
        found = {k for c, kind in who.kinds.items() if kind in ("username", "email", "name") for (k,) in
                 self.db.execute(f"SELECT CAST({_q(who.key)} AS TEXT) FROM {_q(who.name)} WHERE lower({_q(c)}) = ?", (name.lower(),)).fetchall()}
        return found.pop() if len(found) == 1 else None

    def nobodys(self, table: str, column: str, value: object):
        """Something of the same form that is not there."""
        for _ in range(50):
            if isinstance(value, int) or re.fullmatch(r"\d+", str(value)):
                other: object = random.randint(10**8, 2 * 10**9)
                other = other if isinstance(value, int) else str(other)
            else:
                other = str(uuid.uuid4()) if re.fullmatch(r"(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", str(value)) else _Faker.shape(random.Random(), str(value))
                other = other if other != value else f"{other}{random.randint(10, 99)}"
            if self.row(table, column, other) is None:
                return other
        raise RuntimeError(f"no free value like those of {table}.{column}")


@dataclass
class Instead:
    """What the application is asked, and how its answer is put right again."""
    path: str
    query: str
    body: bytes
    said: dict[str, str]            # what does not exist -> what was asked for
    locks: list[Lock]

    def back(self, text: str) -> str:
        for ours, theirs in self.said.items():
            text = text.replace(ours, theirs)
        return text


class Locks:
    def __init__(self, file: str, database: str, plan: Plan, *, login: tuple[str, str] = ("", ""), cookie: str = "", staff: str = "", members: str = "", key_fields: str = "", again: float = 10) -> None:
        """`login`: the address at which one signs in, and the name of the field for the name. `cookie`: the application's own."""
        from adf.decoy.live import open_live
        self.file, self.again, self._due, self._when, self.login, self.cookie = Path(file), again, 0.0, 0.0, login, cookie
        self._db = open_live(database, "application.locks")
        self._lock, self.plan = threading.RLock(), plan
        self.whose = Whose(self._db, plan, staff=staff, members=members)
        self.keys = {k.strip().lower() for k in key_fields.split(",") if k.strip()}
        self._signed_in: OrderedDict[str, str] = OrderedDict()
        #: Who is signed in with what outlives a restart. The token itself is not in it.
        self._kept = sqlite3.connect(self.file.with_name("signed_in.sqlite"), check_same_thread=False, isolation_level=None)
        self.file.with_name("signed_in.sqlite").chmod(0o600)
        self._kept.execute("CREATE TABLE IF NOT EXISTS who (token TEXT PRIMARY KEY, person TEXT)")
        self.locks: list[Lock] = []
        self.read()

    def read(self) -> None:
        self._due = time.monotonic() + self.again
        with contextlib.suppress(OSError, ValueError, TypeError):           # a file that cannot be read changes nothing
            when = self.file.stat().st_mtime_ns
            if when != self._when:
                self.locks, self._when = load(self.file), when

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def noticed(self, method: str, path: str, typed: list[tuple[str, object]], answer) -> None:
        """Somebody has signed in: whatever the answer gives them is theirs from now on."""
        if method != "POST" or path != self.login[0] or answer.status_code >= 400:
            return
        name = next((str(v) for n, v in typed if n == self.login[1]), "")
        given = [value.partition(";")[0] for n, _, value in (h.partition("=") for h in answer.headers.get_list("set-cookie")) if n.strip() == self.cookie]
        with contextlib.suppress(ValueError):
            given += [str(v) for _, v in twins._fields(answer.text) if isinstance(v, str)] if "json" in answer.headers.get("content-type", "") else []
        tokens = [t for t in map(_bare, given) if len(t) >= 16]
        with self._lock, self._db.at_once():
            person = self.whose.person(name) if name and tokens else None
        for token in tokens if person is not None else ():
            self._signed_in[self._digest(token)] = person
            self._kept.execute("INSERT OR REPLACE INTO who VALUES (?, ?)", (self._digest(token), person))
            if len(self._signed_in) > _MOST:
                self._signed_in.popitem(last=False)

    def who(self, tokens: list[str], keys: list[str]) -> tuple[str | None, bool]:
        """(the person, is it certain?)"""
        for token in tokens:
            digest = self._digest(token)
            if digest not in self._signed_in and (row := self._kept.execute("SELECT person FROM who WHERE token = ?", (digest,)).fetchone()):
                self._signed_in[digest] = row[0]
            if digest in self._signed_in:
                return self._signed_in[digest], True
        me = self.plan.tables[self.plan.identity]
        for key in keys:
            for c in (c for c, kind in me.kinds.items() if kind == "token"):
                if (found := self._db.execute(f"SELECT CAST({_q(me.key)} AS TEXT) FROM {_q(me.name)} WHERE {_q(c)} = ?", (key,)).fetchone()) is not None:
                    return found[0], True
        return None, not tokens and not keys

    def brought(self, headers, cookies, query: str) -> tuple[list[str], list[str]]:
        """(tokens, API keys) in a request."""
        tokens = [t for t in (_bare(headers.get("authorization", "")), _bare(cookies.get(self.cookie, "") if self.cookie else "")) if t]
        return tokens, [v for n, v in urllib.parse.parse_qsl(query) if n.lower() in self.keys] + [_bare(headers[k]) for k in self.keys if headers.get(k)]

    def instead(self, method: str, path: str, query: str, body: bytes, kind: str, tokens: list[str], keys: list[str]) -> tuple[Instead | None, str]:
        """(what to ask instead, a remark for the log). May ask the database: call it in a thread."""
        if time.monotonic() >= self._due:
            self.read()
        some = [x for x in self.locks if x.method == method and fits(x.route, path)]
        if not some:
            return None, ""
        with self._lock, self._db.at_once():
            person, certain = self.who(tokens, keys)
            if not certain and not (some := [x for x in some if x.guest or x.kind != "owner"]):         # what is open to the whole world is closed to a session that somebody has made up
                return None, "a lock was passed: nobody knows whose session this is"
            return apply(some, self.whose, method, path, query, body, kind, person)


def _bare(token: str) -> str:
    """`Bearer abc` and "abc" are abc."""
    return urllib.parse.unquote(token).strip().strip('"').rpartition(" ")[2]


def apply(some: list[Lock], whose: Whose, method: str, path: str, query: str, body: bytes, kind: str, person: str | None) -> tuple[Instead | None, str]:
    from adf.protect.breach import Sent
    from adf.protect.ways import places, put
    s = Sent("", method, path, query, body=body.decode("utf-8", "surrogateescape"), kind=kind)
    said, used = {}, []
    for x in sorted(some, key=lambda x: x.kind != "owner"):             # whose it is has to be read as it was sent
        if x.kind in ("text", "digits"):
            for p in places(s):
                if p.where == x.where and _called(p, path) == x.name and isinstance(p.value, str) and (tame := _tame(p.value, x.kind)) != p.value:
                    s = put(s, p, tame)
                    used.append(x)
            continue
        if person is not None and whose.runs_the_site(person):
            continue
        if x.kind == "field":
            while p := next((p for p in places(s) if p.where in _BODY.get(x.where, (x.where,)) and p.name.lower() == x.name.rpartition(".")[2]), None):
                s = _without(s, p)
                used.append(x)
            continue
        if x.kind == "page" or x.kind == "signed" and person is None:
            if not said:
                last = urllib.parse.unquote([y for y in s.path.split("/") if y][-1])
                other = f"{last}-{random.randint(10**5, 10**6)}"
                said[other] = last
                s = replace(s, path=s.path.rstrip("/").rpartition("/")[0] + "/" + urllib.parse.quote(other, safe=""), query="")
            used.append(x)
            continue
        if x.kind != "owner" or not (x.guest if person is None else x.signed):
            continue
        for p in places(s):
            if p.where == x.where and _called(p, path) == x.name and isinstance(p.value, str | int) and not isinstance(p.value, bool) and str(p.value) not in said \
                    and whose.somebody_elses(x.table, x.column, p.value, person):
                other = whose.nobodys(x.table, x.column, p.value)
                s, said[str(other)] = put(s, p, other), str(p.value)
                used.append(x)
    if not used:
        return None, ""
    return Instead(s.path, s.query, s.body.encode("utf-8", "surrogateescape"), said, used), f"locked: {'; '.join(dict.fromkeys(map(str, used)))}"


_BODY = {"json": ("json", "form"), "form": ("json", "form")}
_ENDS = str.maketrans({"'": "\u2019", '"': "\u201d", "`": "\u2019", "\\": None, "\0": None})


def _tame(value: str, kind: str) -> str:
    """O'Brien stays readable, and ends no text in a command. Where a number belongs there is nothing to end, and only a number is one."""
    if kind == "digits":
        return value if re.fullmatch(r"-?\d*\.?\d*", value) else "".join(re.findall(r"^\s*(\d+)", value)) or "0"
    return value.translate(_ENDS)


def _without(s, p):
    """The request without this field."""
    if p.where == "json":
        doc = x = json.loads(s.body)
        for k in p.at[:-1]:
            x = x[k]
        del x[p.at[-1]]
        return replace(s, body=json.dumps(doc, ensure_ascii=False))
    pairs = urllib.parse.parse_qsl(s.query if p.where == "query" else s.body, keep_blank_values=True)
    text = urllib.parse.urlencode(pairs[:p.at[0]] + pairs[p.at[0] + 1:])
    return replace(s, query=text) if p.where == "query" else replace(s, body=text)


def _called(p, path: str) -> str:
    """The name of a place, as a lock has it. In a list of things each of them is one."""
    if p.where == "path":
        return str(sum(bool(x) for x in path.split("/")[:p.at[0]]) + 1)
    return ".".join(_ANY if isinstance(k, int) else str(k) for k in p.at).lower() if p.where == "json" else p.name.lower()


def save(locks: list[Lock], file: Path) -> None:
    new = file.with_suffix(".new")
    new.touch(mode=0o600)
    new.write_text(json.dumps([asdict(x) for x in locks], indent=1) + "\n", encoding="utf-8")
    new.replace(file)


def load(file: Path) -> list[Lock]:
    return [Lock(**x) for x in json.loads(file.read_text(encoding="utf-8"))]
