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

One lock needs no practice. Every token that the site gives to anybody passes through here. A signed token (JWT) that was made after the proxy came and that has never been given to anybody was made by
somebody else, with a key they have guessed or without one. It arrives broken, and the site says what it says about broken tokens.

What a lock does not do: it knows one hole each, so it closes what practice has found and nothing more. Those who run the site, those who have been let
into something, and somebody of the same household are not in its way. A session that nobody has seen begin is asked who it is, on a page of the site itself. Where practice has found no such page, it is let through and written down, or taken for a stranger's where the hole is open to strangers.
"""

from __future__ import annotations

import base64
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

import httpx

from adf import nested
from adf.addresses import same_page, without_dots
from adf.decoy import let_in
from adf.decoy import twin as twins
from adf.decoy.twin import Plan, _Faker, _q
from adf.proxy import letters, multipart
from adf.proxy.trial import _pattern, _ranks, _says_staff, ways

_MOST = 20_000
_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")          # the last part may be missing: "signed" with nothing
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
    return [p for p in without_dots(urllib.parse.unquote(path)).split("/") if p]


def fits(route: str, path: str) -> bool:
    a, b = parts(route), parts(path)
    return len(a) == len(b) and all(x == _ANY or x == y.lower() for x, y in zip(a, b, strict=True))


def _as_uuid(text: str) -> str:
    """Go, Java and Python read an identifier also without its hyphens, in brackets and as `urn:uuid:`."""
    with contextlib.suppress(ValueError):
        return str(uuid.UUID(text)) if 32 <= len(text) <= 45 else ""
    return ""


def _written(value: object, number: bool) -> list[str]:
    """What an application may take this for. 07, 7.0, 7e0, 0x7 and "7 apples" are 7 for one or another of them, and an identifier in capitals, or with .json behind it, is the same one."""
    first = str(value)
    said = re.sub(r"[\x00-\x20\x7f]+$|^[\x00-\x20]+", "", first)
    out = [first, said, said.lower(), said.partition(";")[0], said.partition("\0")[0], re.sub(r"(?i)\.(json|xml|html?)$", "", said)]
    out += [_as_uuid(x) for x in out[1:]]
    if len(said) <= 40:
        with contextlib.suppress(ValueError, OverflowError):
            out.append(str(int(said)))
        with contextlib.suppress(ValueError, OverflowError):
            out += [str(int(x))] if (x := float(said)) == int(x) and abs(x) < 2**63 else []
        with contextlib.suppress(ValueError):
            out.append(str(int(said, 0)))
        if number and not _as_uuid(said) and (m := re.match(r"\+?0*(\d{1,18})", said)):
            out.append(m[1])
    return [x for x in dict.fromkeys(out) if x]


class Whose:
    """To whom does a thing belong, and is that somebody else? `db` has `execute` as sqlite3 has it."""

    def __init__(self, db, plan: Plan, *, staff: str = "", members: str = "") -> None:
        self.db, self.plan, self.way = db, plan, ways(plan)
        self._ranks, self._staff = _ranks(plan), _pattern(staff, plan)
        self._members = let_in.rules(members, plan)
        self._shared = [re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups() for t in plan.tables.values() if t.members]

    def _one(self, columns: list[str], table: str, column: str, value: object):
        return self.db.execute(f"SELECT {', '.join(f'CAST({_q(c)} AS TEXT)' for c in columns)} FROM {_q(table)} WHERE CAST({_q(column)} AS TEXT) = ?", (nested.whole(str(value)),)).fetchone()

    def row(self, table: str, column: str, value: object) -> dict[str, str] | None:
        """The row this value names. An application takes 07 and an identifier in capitals for the same thing, so they are tried as well."""
        t = self.plan.tables[table]
        for text in _written(value, self._is_number(table, column)):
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

    def _is_number(self, table: str, column: str) -> bool:
        t = self.plan.tables[table]
        return column == t.key and not re.search("CHAR|TEXT|CLOB|UUID", t.columns.get(column, "").upper())

    def has_beside_it(self, table: str, number: object, words) -> bool:
        """Does one of these words stand in the row with this number?"""
        words = {str(x) for x in words if len(str(x)) > 2 and not self.reads_a_number(x)}
        key = self.plan.tables[table].key
        if not key or not words:
            return False
        for text in _written(number, False):
            if row := self.db.execute(f"SELECT * FROM {_q(table)} WHERE CAST({_q(key)} AS TEXT) = ?", (text,)).fetchone():
                return bool(words & {x for x in tuple(row) if isinstance(x, str)})
        return False

    def reads_a_number(self, value: object) -> bool:
        """7, 07, "7 " and 7.0. "13 Main Street" and an identifier that begins with a digit are none."""
        return any(re.fullmatch(r"-?\d+", x) for x in _written(value, False))

    def person_by(self, column: str, value: object) -> str | None:
        who = self.plan.tables[self.plan.identity]
        found = self._one([who.key], who.name, column, value) if value not in (None, "") and column in (who.key, *who.columns) else None
        return found and found[0]

    def nobodys(self, table: str, column: str, value: object):
        """Something of the same form that is not there."""
        for _ in range(50):
            if any(re.fullmatch(r"-?\d+", x) for x in _written(value, self._is_number(table, column))):       # "1 " would become "1 60", and that is 1 for many
                other: object = random.randint(10**8, 2 * 10**9)
                other = str(other) if isinstance(value, str) else other
            else:
                other = str(uuid.uuid4()) if _as_uuid(str(value)) else _Faker.shape(random.Random(), str(value))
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
    def __init__(self, file: str, database: str, plan: Plan, *, application: str = "", login: tuple[str, str] = ("", ""), cookie: str = "", staff: str = "", members: str = "", key_fields: str = "", again: float = 10) -> None:
        """`application`: where it listens, so that it can be asked whose session one is. `login`: the address at which one signs in, and the name of the field for the name. `cookie`: its own."""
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
        self._kept.executescript("CREATE TABLE IF NOT EXISTS who (token TEXT PRIMARY KEY, person TEXT); CREATE TABLE IF NOT EXISTS given (token TEXT PRIMARY KEY, until REAL); "
                                 "CREATE TABLE IF NOT EXISTS about (what TEXT PRIMARY KEY, value REAL)")
        self._kept.execute("INSERT OR IGNORE INTO about VALUES ('began', ?)", (time.time(),))
        self._about = dict(self._kept.execute("SELECT what, value FROM about"))
        self.locks: list[Lock] = []
        self.me: dict[str, str] = {}
        self._application = httpx.Client(base_url=application, timeout=5, trust_env=False) if application else None
        self.read()

    def read(self) -> None:
        self._due = time.monotonic() + self.again
        with contextlib.suppress(OSError, ValueError, TypeError):           # a file that cannot be read changes nothing
            when = self.file.stat().st_mtime_ns
            self.me = me_in(self.file)
            if when != self._when:
                self.locks, self._when = load(self.file), when

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(nested.whole(token).encode()).hexdigest()

    def noticed(self, method: str, path: str, typed: list[tuple[str, object]], answer, before: list[str]) -> None:
        """Somebody has signed in: whatever the answer gives them is theirs from now on. `before`: the session they came with, which may be somebody else's now.
        Where the site can be asked who somebody is, it is asked. What was typed does not say it: ' OR 1=1 is nobody's name."""
        if method != "POST" or not same_page(path, self.login[0]):
            return
        for token in before:
            self._signed_in.pop(self._digest(token), None)
            self._kept.execute("DELETE FROM who WHERE token = ?", (self._digest(token),))
        if self.me or answer.status_code >= 400:
            return
        name = next((str(v) for n, v in typed if n == self.login[1]), "")
        given = [value.partition(";")[0] for n, _, value in (h.partition("=") for h in answer.headers.get_list("set-cookie")) if n.strip() == self.cookie]
        with contextlib.suppress(ValueError):
            given += [str(v) for _, v in twins._fields(answer.text) if isinstance(v, str)] if "json" in answer.headers.get("content-type", "") else []
        tokens = [t for t in map(_bare, given) if len(t) >= 16]
        with self._lock, self._db.at_once():
            person = self.whose.person(name) if name and tokens else None
        for token in tokens if person is not None else ():
            self._is(token, person)

    # -- tokens that nobody was given --

    def gives(self, answer) -> None:
        """Remembers every signed token in an answer, as a digest."""
        text = "\n".join(answer.headers.get_list("set-cookie"))
        if b"eyJ" in answer.content:
            text += "\n" + answer.content.decode("utf-8", "replace")
        for token in dict.fromkeys(_JWT.findall(text)) if "eyJ" in text else ():
            says, now = _claims(token), time.time()
            iat, exp = (says.get(k) for k in ("iat", "exp"))
            lasts = float(exp - iat) if _number(iat) and _number(exp) else 0.0
            with self._lock:
                self._kept.execute("INSERT OR REPLACE INTO given VALUES (?, ?)", (self._digest(token), exp if _number(exp) else now + 90 * 86400))
                for what, value in (("dated", 1.0), ("lasts", lasts)):
                    if _number(iat) and value > self._about.get(what, 0.0):
                        self._about[what] = value
                        self._kept.execute("INSERT OR REPLACE INTO about VALUES (?, ?)", (what, value))
                if random.random() < 0.01:
                    self._kept.execute("DELETE FROM given WHERE until < ?", (now - 86400,))

    def never_given(self, tokens: list[str]) -> bool:
        """Is one of these a signed token that this site has given to nobody? Only if we would have seen it: whoever signed in before the proxy came stays signed in."""
        for token in tokens:
            if not _JWT.fullmatch(token) or not self._about.get("dated"):
                continue
            with self._lock:
                if self._kept.execute("SELECT 1 FROM given WHERE token = ?", (self._digest(token),)).fetchone():
                    continue
            made, lasts = _claims(token).get("iat"), self._about.get("lasts", 0.0)
            if not _number(made) or made > self._about["began"] + 5 or lasts and time.time() - made > lasts + 60:
                return True
        return False

    def broken(self, headers: dict[str, str]) -> dict[str, str]:
        """The same request with a token that nobody can read."""
        spoil = lambda m: "".join(random.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") if c != "." else c for c in m[0])
        return {k: _JWT.sub(spoil, v) if k.lower() in ("authorization", "cookie") else v for k, v in headers.items()}

    def _is(self, token: str, person: str) -> None:
        self._signed_in[self._digest(token)] = person
        self._kept.execute("INSERT OR REPLACE INTO who VALUES (?, ?)", (self._digest(token), person))
        if len(self._signed_in) > _MOST:
            self._signed_in.popitem(last=False)

    def _says_the_site(self, carried: dict[str, str]) -> tuple[str | None, bool]:
        """The page on which it tells a visitor who they are (`Locksmith.who_am_i`), opened with the session of this one."""
        with contextlib.suppress(httpx.HTTPError, ValueError):
            answer = self._application.get(self.me["path"], headers=letters.sent_on(carried))
            if answer.status_code in (401, 403):
                return None, True                           # it does not know this session either
            if answer.status_code < 300:
                person = self.whose.person_by(self.me["column"], flat(answer.json()).get(self.me["at"]))
                return person, person is not None
        return None, False

    def who(self, tokens: list[str], keys: list[str], carried: dict[str, str] | None = None) -> tuple[str | None, bool]:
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
        if tokens and self.me and self._application is not None:
            person, certain = self._says_the_site(carried or {})
            if person is not None:
                for token in tokens if len(tokens) == 1 else ():        # with two of them the site has believed one, and we do not know which
                    self._is(token, person)
            return person, certain
        return None, not tokens and not keys

    def brought(self, headers, cookies, query: str) -> tuple[list[str], list[str], dict[str, str]]:
        """(tokens, API keys, the headers with the session) of a request."""
        carried = {k: headers[k] for k in ("authorization", "cookie") if headers.get(k)}
        tokens = [t for t in (_bare(headers.get("authorization", "")), _bare(cookies.get(self.cookie, "") if self.cookie else "")) if t]
        return tokens, [v for n, v in urllib.parse.parse_qsl(query) if n.lower() in self.keys] + [_bare(headers[k]) for k in self.keys if headers.get(k)], carried

    def instead(self, method: str, path: str, query: str, body: bytes, kind: str, tokens: list[str], keys: list[str], carried: dict[str, str] | None = None,
                meant: set[str] | None = None) -> tuple[Instead | None, str]:
        """(what to ask instead, a remark for the log). `meant`: every method the application may take this one for. May ask the database: call it in a thread."""
        if time.monotonic() >= self._due:
            self.read()
        method = "GET" if method == "HEAD" else method          # its answer says how long the page is
        some = [x for x in self.locks if x.method in (meant or {method}) and fits(x.route, path)]
        if not some:
            return None, ""
        with self._lock, self._db.at_once():
            person, certain = self.who(tokens, keys, carried)
            if not certain and not (some := [x for x in some if x.guest or x.kind != "owner"]):         # what is open to the whole world is closed to a session that somebody has made up
                return None, "a lock was passed: nobody knows whose session this is"
            return apply(some, self.whose, method, path, query, body, kind, person)


def _number(x: object) -> bool:
    return isinstance(x, int | float) and not isinstance(x, bool)


def _claims(token: str) -> dict:
    part = token.split(".")[1]
    with contextlib.suppress(ValueError):
        said = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return said if isinstance(said, dict) else {}
    return {}


def _bare(token: str) -> str:
    """`Bearer abc` and "abc" are abc."""
    return urllib.parse.unquote(token).strip().strip('"').rpartition(" ")[2]


def apply(some: list[Lock], whose: Whose, method: str, path: str, query: str, body: bytes, kind: str, person: str | None) -> tuple[Instead | None, str]:
    from adf.protect.breach import Sent
    from adf.protect.ways import places, put
    s, used, unread = Sent("", method, path, query, kind=kind), [], None
    said: dict[str, str] = {}
    if about := next((x for x in some if x.where in _BODY), None):
        read, changed, written = _readable(body, kind)
        if read is None:                                                # the application may read what we cannot
            return Instead(path, query, b"", {}, [about]), f"locked: {about} (what was sent cannot be read, so it does not arrive)"
        s = replace(s, body=read, kind=written or kind)
        used, unread = [about] if changed else [], bool(written)
    else:
        written, s = "", replace(s, body=body.decode("utf-8", "surrogateescape"))
    for x in sorted(some, key=lambda x: x.kind != "owner"):             # whose it is has to be read as it was sent
        if x.kind in ("text", "digits"):
            for p in places(s):
                if _is_at(p, path, x) and isinstance(p.value, str) and (tame := _tame(p.value, x.kind)) != p.value:
                    s = put(s, p, tame)
                    used.append(x)
            continue
        if person is not None and whose.runs_the_site(person):
            continue
        if x.kind == "field":
            if (less := _without(s, x)) != s:
                s = less
                used.append(x)
            continue
        if x.kind == "page" or x.kind == "signed" and person is None:
            if not any(y.kind in ("page", "signed") for y in used):         # once is enough, whatever else in it has been asked after
                last = urllib.parse.unquote([y for y in s.path.split("/") if y][-1])
                other = f"{last}-{random.randint(10**5, 10**6)}"
                said[other] = last
                s = replace(s, path=s.path.rstrip("/").rpartition("/")[0] + "/" + urllib.parse.quote(other, safe=""), query="")
            used.append(x)
            continue
        if x.kind != "owner" or not (x.guest if person is None else x.signed):
            continue
        for p in places(s):
            if _is_at(p, path, x) and isinstance(p.value, str | int | float) and not isinstance(p.value, bool) and str(p.value) not in said \
                    and whose.somebody_elses(x.table, x.column, p.value, person):
                other = whose.nobodys(x.table, x.column, p.value)
                s, said[str(other)] = put(s, p, other), str(p.value)
                used.append(x)
    if not used:
        return None, ""
    if unread:                                                          # a form with files: we have read its fields, and do not write such forms
        sent = b"" if any(x.where in _BODY for x in used) else body
    else:
        sent = s.body.encode(_encoding(body, kind), "surrogateescape") if any(x.where in _BODY for x in used) else body
    return Instead(s.path, s.query, sent, said, used), f"locked: {'; '.join(dict.fromkeys(map(str, used)))}"


_BODY = ("json", "form")
_ENDS = str.maketrans({"'": "\u2019", '"': "\u201d", "`": "\u2019", "\\": None, "\0": None})


def _tame(value: str, kind: str) -> str:
    """O'Brien stays readable, and ends no text in a command. Where a number belongs there is nothing to end, and only a number is one."""
    if kind == "digits":
        return value if re.fullmatch(r"-?\d*\.?\d*", value) else "".join(re.findall(r"^\s*(\d+)", value)) or "0"
    return value.translate(_ENDS)


def _name(name: str) -> str:
    """creator_id, creatorId and creatorId[] are one field for an application that takes them all."""
    return re.sub(r"\[\w*\]|[_-]", "", name.lower())


def _without(s, x: Lock):
    """The request without this field, wherever in it it stands, and whatever is in it."""
    last = x.name.rpartition(".")[2]

    def less(y):
        return {k: less(v) for k, v in y.items() if _name(k) != last} if isinstance(y, dict) else [less(v) for v in y] if isinstance(y, list) else y
    if x.where == "query":
        return _fewer(s, "query", last)
    if s.body[:1] in ("{", "[") or "json" in s.kind:
        with contextlib.suppress(ValueError):
            doc = nested.loads(s.body)
            return s if (new := less(doc)) == doc else replace(s, body=json.dumps(new, ensure_ascii=False))
        return s
    return _fewer(s, "body", last)


def _fewer(s, where: str, name: str):
    pairs = urllib.parse.parse_qsl(getattr(s, where), keep_blank_values=True)
    kept = [(n, v) for n, v in pairs if _name(n) != name]
    return s if len(kept) == len(pairs) else replace(s, **{where: urllib.parse.urlencode(kept)})


def _encoding(body: bytes, kind: str) -> str:
    return json.detect_encoding(body) if "json" in kind.lower() or body[:3] == b"\xef\xbb\xbf" or b"\0" in body[:4] else "utf-8"


def _readable(body: bytes, kind: str) -> tuple[str | None, bool, str]:
    """(what was filled in, was a field there twice, how to read it if not as it says). None: an application might still find something in it.
    Python's JSON takes the last of two fields with one name and others take the first, so only one of them is sent on."""
    if not body.strip():
        return "", False, ""
    if "multipart/" in kind.lower():
        return multipart.as_form(body, kind), False, "application/x-www-form-urlencoded"
    try:
        text = body.decode(_encoding(body, kind), "surrogateescape")
    except (UnicodeDecodeError, LookupError):
        return None, False, ""
    if "json" not in kind.lower() and text.lstrip()[:1] not in ("{", "["):
        return text, False, ""
    twice = []

    def one(pairs):
        twice.append(len({k for k, _ in pairs}) < len(pairs))
        return dict(pairs)
    try:
        if nested.too_deep(text):
            return None, False, ""
        doc = json.loads(text, object_pairs_hook=one)
    except ValueError:
        return None, False, ""
    return (json.dumps(doc, ensure_ascii=False), True, "") if any(twice) else (text.lstrip(), False, "")


def _is_at(p, path: str, x: Lock) -> bool:
    """A field of a body is the same one in a form and in JSON: many an application reads both."""
    if p.where == x.where:
        return _called(p, path) == x.name
    return {p.where, x.where} == set(_BODY) and _called(p, path).rpartition(".")[2] == x.name.rpartition(".")[2]


def _called(p, path: str) -> str:
    """The name of a place, as a lock has it. In a list of things each of them is one."""
    if p.where == "path":
        return str(sum(bool(x) for x in path.split("/")[:p.at[0]]) + 1)
    return re.sub(r"(?<=.)(\.\*)+$", "", ".".join(_ANY if isinstance(k, int) else _name(str(k)) for k in p.at)) if p.where == "json" else _name(p.name)


def flat(said: object) -> dict[str, object]:
    """Each value of a JSON answer, by where it stands: .item.email"""
    out, todo = {}, [("", said)]
    while todo:
        at, x = todo.pop()
        if isinstance(x, dict):
            todo += [(f"{at}.{k}", v) for k, v in x.items()]
        elif isinstance(x, list):
            todo += [(f"{at}[{i}]", v) for i, v in enumerate(x)]
        else:
            out[at] = x
    return out


def save(locks: list[Lock], file: Path, me: dict[str, str] | None = None) -> None:
    """`me`: the page on which the site says who somebody is: path, at (where on it), column."""
    new = file.with_suffix(".new")
    new.touch(mode=0o600)
    new.write_text(json.dumps({"me": me or {}, "locks": [asdict(x) for x in locks]}, indent=1) + "\n", encoding="utf-8")
    new.replace(file)


def load(file: Path) -> list[Lock]:
    return [Lock(**x) for x in json.loads(file.read_text(encoding="utf-8"))["locks"]]


def me_in(file: Path) -> dict[str, str]:
    return json.loads(file.read_text(encoding="utf-8"))["me"]
