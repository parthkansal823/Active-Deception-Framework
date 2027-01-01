"""
Try it on a copy first (semester 8, `decoy.trial_upstream`).

Own view keeps what is READ from leaving. A request that changes something still reached the real application, so whoever found a hole could delete or alter what is
somebody else's. Of 46 published holes of this kind, 32 do only that (docs/IDEAS_SEM8.md, 5).

Here the change is carried out on a copy first, and we look at which rows it touched and whose they are. Only the visitor's own, or nobody's: the real application gets it.
Somebody else's: it does not, and the copy is put right. Nothing is guessed from the request. A number in the address, one hidden in the body, a statement that changes a
whole table: what counts is what it did.

THIS COPY HOLDS THE REAL DATA, unlike all others, and nobody ever gets an answer from it. The first version held invented people. Then a condition that is true of the real data
only ("delete the notes of whoever has this address") did nothing in the copy and everything in the application, and sharing something with a colleague by their name failed.

HOW. Triggers in that copy write down every row that is inserted, changed or deleted, what it referred to, and the statement that takes it back. That costs as much as the
change itself, however large the database is. When the application has made the change too, the rows are taken over from its database, or a key it has drawn for somebody new
would not be known here.

WHAT IS NOT THE VISITOR'S TO CHANGE
  * a row that belongs to somebody else, found by its references as everywhere (adf/decoy/twin.py)
  * a new row in somebody else's name
  * a rank: to make themselves, or a new account, one of those who run the site

WHO MAY ALL THE SAME
  * whoever runs the site: `is_admin` is set, or their role is called admin, staff, moderator... (`decoy.staff_words` for other names). Until 2026-12-30 it was anybody of
    another rank than most, which a member who pays has as well. An assistant that signs in as one of them has only the rights of the person it asks for
  * members, in what somebody has let them into (`decoy.member_rows`)
  * everybody, what a person has declared: `decoy.may_change: message, user.password@/reset, post.likes`, each a table or a column, on every page or on one

WHAT THE COPY REFUSES is not asked of the real application either: it has the same data and would refuse it too, and a way to be refused here and accepted there would be a
way around all of this. Only a sign-in goes on, since the name and the password have been proven here.

AN APPLICATION MAY ANSWER FIRST AND WRITE AFTERWARDS. Of 86 changes on Juice Shop 9 were written up to 19 ms after the answer, two of them not at all before it; of 82 on VAmPI and memos
none (2026-12-30). So the copy is looked at when nothing more has come for a while (`wait`), and once more when the application has answered as well. What is only seen then has been done,
and whoever did it is moved. What comes later still blames nobody, since it may be a task the application runs by itself. But from then on it is waited for longer.

ONE AFTER THE OTHER. While a change is tried, no other is, or what one visitor touched would be held against another.

WHAT IT DOES NOT SEE. Rows that belong to nobody (a price, a page of the site), and what happens outside the database (a mail that is sent). And whoever can put a statement of
their own into a CHANGE, and knows of all this, can let it ask whether it runs in a copy: the tables that write everything down are there, and the file has another name. For
such a statement there is the detector. The application must keep its data in SQLite.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from adf.decoy import let_in
from adf.decoy.live import open_live
from adf.decoy.twin import Own, Plan, _q

_LOG, _BETWEEN = "_touched", "\x1f"
_RULE = re.compile(r"(\w+)(?:\.(\w+))?(?:@(/\S*))?")
#: Seconds between the answer and the look at the copy: with an application not known yet, with one that was never late in so many changes, and at most.
_AT_FIRST, _PROMPT, _ENOUGH, _AT_MOST = 0.03, 0.005, 20, 0.1
_FLAGS = {"admin", "is_admin", "isadmin", "is_staff", "is_superuser"}
_RANKS = _FLAGS | {"role", "user_role", "userrole", "status"}
_STAFF = r"admin\w*|super_?admin\w*|superuser|root|staff|host|owner|operator|moderator"


@dataclass(frozen=True)
class Touch:
    table: str
    op: str                         # insert, update or delete
    row: int
    columns: tuple[str, ...]        # that have another value now
    owner: str | None               # the key of the account, None: nobody's
    rank: bool = False

    def __str__(self) -> str:
        return f"{self.op} {self.table}{'.' + '+'.join(self.columns[:4]) if self.op == 'update' else ''}{' (a rank)' if self.rank else ''}"


def ways(plan: Plan) -> dict[str, tuple[str, str]]:
    """table -> (the column that leads towards its owner, the table it leads to). As twin._owners goes."""
    shared = {t.name: ("", t.members) for t in plan.tables.values() if t.members}
    out, waiting = {plan.identity: ("", ""), **shared}, [t for t in plan.tables.values() if t.personal and t.name != plan.identity and t.name not in shared]
    while ready := [t for t in waiting if any(to in out for to in t.refs.values())]:
        for t in ready:
            waiting.remove(t)
            column = next((c for c, to in t.refs.items() if to == plan.identity), None) or next((c for c, to in t.refs.items() if to in shared), None) or next(c for c, to in t.refs.items() if to in out)
            out[t.name] = column, t.refs[column]
    return out


def _ranks(plan: Plan) -> list[str]:
    who = plan.tables[plan.identity]
    return [c for c in who.columns if c.lower() in _RANKS and c != who.key and c not in who.refs]


def _pattern(words: str, plan: Plan) -> re.Pattern:
    """`words` counts also where `learn` has found the role to be an ordinary one: the operator knows better."""
    ordinary = "|".join(map(re.escape, plan.tables[plan.identity].ordinary))
    return re.compile("|".join([*(re.escape(w.strip()) for w in words.split(",") if w.strip()), rf"(?!(?:{ordinary})$)(?:{_STAFF})" if ordinary else _STAFF]), re.I)


def _says_staff(column: str, value: object, pattern: re.Pattern) -> bool:
    return str(value).lower() not in ("0", "false", "f", "no", "none", "") if column.lower() in _FLAGS else bool(pattern.fullmatch(str(value)))


def staff_in(conn: sqlite3.Connection, plan: Plan, words: str = "") -> set:
    """The accounts that run the site: `is_admin` is set, or their role is called admin, staff, moderator or by one of these words."""
    return {key for key, *_ in ranks_of_staff(conn, plan, words)}


def ranks_of_staff(conn: sqlite3.Connection, plan: Plan, words: str = "") -> list[tuple]:
    """(account, column, value) of each word that says so."""
    who, pattern = plan.tables[plan.identity], _pattern(words, plan)
    return [(key, c, value) for c in _ranks(plan) for key, value in conn.execute(f"SELECT {_q(who.key)}, {_q(c)} FROM {_q(who.name)}") if _says_staff(c, value, pattern)]


class Trial:
    def __init__(self, database: str, plan: Plan, live: str, *, may: str = "", members: str = "", staff: str = "") -> None:
        for name, path in (("trial_database", database), ("live_database", live)):
            if not Path(path).is_file():
                raise ValueError(f"decoy.{name}: {path!r} is no file. Changes can be tried first where the application keeps its data in SQLite")
        self._live = open_live(live, "decoy.trial_upstream")
        self.plan, self.lock, self._way = plan, asyncio.Lock(), ways(plan)
        self._db = sqlite3.connect(database, timeout=10, check_same_thread=False, isolation_level=None)
        self._members = let_in.rules(members, plan)
        self._may = []
        for text in filter(None, (r.strip() for r in may.split(","))):
            m = _RULE.fullmatch(text)
            if not m or m[1] not in plan.tables:
                raise ValueError(f"decoy.may_change: {text!r} is neither a table nor table.column, with or without @/page")
            self._may.append((m[1], m[2], re.compile("[^/]+".join(map(re.escape, m[3].split("{id}")))) if m[3] else None))
        #: Tables without row numbers, and tables that are no real ones: a change there is not seen.
        self.unseen: list[str] = []
        self._known: dict[object, str] = {}
        self._kept: dict[str, list[str]] = {}       # table -> the columns that say whose a row is
        self._columns: dict[str, list[str]] = {}    # table -> those that hold something, and are not worked out
        self._install()
        self._ranks, self._staff = _ranks(plan), _pattern(staff, plan)
        self._mark, self._sequence = 0, {}
        self.draws = False                          # a page was read of which each copy draws its own, such as a captcha: that is to stay as it is
        self.trusted = False                        # whoever makes this change has been let into what it touches
        self.late = False                           # the copy has not answered the last request in time
        self._latest, self._changes, self._undone = 0.0, 0, False      # how late this application has ever written, after how many changes, and whether the last of them was taken back

    # -- writing down what is touched ------------------------------------------------------

    def _install(self) -> None:
        run = self._db.execute
        run("BEGIN IMMEDIATE")
        run(f"CREATE TABLE IF NOT EXISTS {_LOG} (n INTEGER PRIMARY KEY AUTOINCREMENT, t TEXT, op TEXT, row INTEGER, changed TEXT, was TEXT, now TEXT, back TEXT)")
        for (name,) in run("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name <> ?", (_LOG,)).fetchall():
            columns = [c for _, c, *_, hidden in run(f"PRAGMA table_xinfo({_q(name)})").fetchall() if not hidden]
            try:
                run(f"SELECT rowid FROM {_q(name)} LIMIT 1").fetchone()
                self._watch(name, columns)
            except sqlite3.Error:
                self.unseen.append(name)
        run("COMMIT")

    def _watch(self, name: str, columns: list[str]) -> None:
        t, lit = self.plan.tables.get(name), lambda text: "'" + text.replace("'", "''") + "'"
        kept = [c for c in dict.fromkeys([*([t.key] if t else []), *(t.refs if t else ())]) if c in columns]
        self._kept[name], self._columns[name] = kept, columns
        # these run in the SQLite of the application, which may be old and small: memos 0.8.3 has one without the functions for JSON
        about = lambda which: f" || '{_BETWEEN}' || ".join(f"coalesce('v' || CAST({which}.{_q(c)} AS TEXT), 'n')" for c in kept) or "''"
        # row number and columns are put together as a statement that takes the change back (sqlite.org/undoredo.html)
        put = " || ',' || ".join(f"{lit(_q(c) + ' = ')} || quote(old.{_q(c)})" for c in columns)
        values = " || ',' || ".join(f"quote(old.{_q(c)})" for c in columns)
        changed = " || ".join(f"CASE WHEN old.{_q(c)} IS NOT new.{_q(c)} THEN {lit(c + chr(10))} ELSE '' END" for c in columns)
        said = {
            "insert": ("new.rowid", "''", "NULL", about("new"), f"{lit(f'DELETE FROM {_q(name)} WHERE rowid = ')} || new.rowid"),
            "update": ("old.rowid", changed, about("old"), about("new"), f"{lit(f'UPDATE {_q(name)} SET rowid = ')} || old.rowid || ',' || {put} || ' WHERE rowid = ' || new.rowid"),
            "delete": ("old.rowid", "''", about("old"), "NULL", f"{lit(f'INSERT OR REPLACE INTO {_q(name)} (rowid, ' + ', '.join(map(_q, columns)) + ') VALUES (')} || old.rowid || ',' || {values} || ')'"),
        }
        for op, (row, what, was, now, back) in said.items():
            # before, so that what the application's own triggers do to the same row is written down after it, whichever of the two was made first
            self._db.execute(f"CREATE TRIGGER IF NOT EXISTS {_q(f'{_LOG}_{name}_{op}')} {'AFTER' if op == 'insert' else 'BEFORE'} {op} ON {_q(name)} BEGIN "
                             f"INSERT INTO {_LOG} (t, op, row, changed, was, now, back) VALUES ({lit(name)}, '{op}', {row}, {what}, {was}, {now}, {back}); END")
        # INSERT OR REPLACE throws out the rows that are in its way, and SQLite runs no trigger for those. They are written down before, as "maybe"
        _, _, was, _, back = said["delete"]
        unique = [[c for *_, c in self._db.execute(f"PRAGMA index_info({_q(i)})")] for _, i, is_unique, _, partial in self._db.execute(f"PRAGMA index_list({_q(name)})").fetchall() if is_unique and not partial]
        whole = [c for _, c, kind, _, _, pk in self._db.execute(f"PRAGMA table_info({_q(name)})").fetchall() if pk == 1 and kind.upper() == "INTEGER"]
        for i, key in enumerate(k for k in [whole, *unique] if k and None not in k):
            same = " AND ".join(f"{_q(c)} = new.{_q(c)}" for c in key)
            old = lambda text: re.sub(r"\bold\.", "o.", text)
            self._db.execute(f"CREATE TRIGGER IF NOT EXISTS {_q(f'{_LOG}_{name}_maybe{i}')} BEFORE INSERT ON {_q(name)} BEGIN "
                             f"INSERT INTO {_LOG} (t, op, row, changed, was, now, back) SELECT {lit(name)}, 'maybe', o.rowid, '', {old(was)}, NULL, {old(back)} FROM {_q(name)} AS o WHERE {same}; END")

    def _written(self) -> list[tuple]:
        """What was written down since `begin`, without what stood in the way of a new row and is still there."""
        found = self._db.execute(f"SELECT n, t, op, row, changed, was, now, back FROM {_LOG} WHERE n > ? ORDER BY n", (self._mark,)).fetchall()
        came, out, seen = {(t, row) for _, t, op, row, *_ in found if op == "insert"}, [], set()
        for n, t, op, row, *rest in found:
            if op == "maybe":
                if (t, row) in seen or (t, row) not in came and self._db.execute(f"SELECT 1 FROM {_q(t)} WHERE rowid = ?", (row,)).fetchone():
                    continue
                seen.add((t, row))
                op = "delete"
            out.append((n, t, op, row, *rest))
        return out

    def begin(self) -> None:
        self.trusted = False
        if self.late:
            self.take_back()
            self.late = False
        elif self.draws:
            self._db.execute(f"DELETE FROM {_LOG}")
        elif self._db.execute(f"SELECT 1 FROM {_LOG} LIMIT 1").fetchone():      # it came when all was over
            self.was_late()
            (self.take_back if self._undone else self.keep)()
        self.draws = False
        self._mark = self._db.execute(f"SELECT coalesce(max(n), 0) FROM {_LOG}").fetchone()[0]
        try:
            self._sequence = dict(self._db.execute("SELECT name, seq FROM sqlite_sequence").fetchall())
        except sqlite3.Error:
            self._sequence = {}

    def forget(self) -> bool:
        """Nothing that was written down so far counts. For adf/protect/retest.py, where the copy itself is what is looked at. True if there was something."""
        self._mark = 0
        there = self._db.execute(f"SELECT 1 FROM {_LOG} LIMIT 1").fetchone() is not None
        if there:
            self._db.execute(f"DELETE FROM {_LOG}")
        return there

    def was_late(self, seconds: float = _AT_FIRST) -> None:
        self._latest = max(self._latest, seconds)

    def wait(self) -> None:
        """Until this application has written what it is going to write."""
        patience = min(_AT_MOST, max(_AT_FIRST, 2 * self._latest)) if self._latest or self._changes < _ENOUGH else _PROMPT
        count = lambda: self._db.execute(f"SELECT max(n) FROM {_LOG}").fetchone()[0]
        with contextlib.suppress(sqlite3.Error):            # whoever is in the middle of it is waited for here
            self._db.execute("BEGIN IMMEDIATE"), self._db.execute("COMMIT")
        began = quiet = time.monotonic()
        there = count()
        while (now := time.monotonic()) - began < patience or now - quiet < _PROMPT and now - began < 1:
            time.sleep(0.003)
            if (more := count()) != there:
                there, quiet = more, time.monotonic()
                self.was_late(quiet - began)
        self._changes += 1

    @contextlib.contextmanager
    def _quietly(self):
        """To write into the copy. The application's own triggers do not run: one that sets the time of the last change would set it anew."""
        run = self._db.execute
        run("BEGIN IMMEDIATE")
        try:
            theirs = run("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND substr(name, 1, ?) <> ?", (len(_LOG), _LOG)).fetchall()
            for name, _ in theirs:
                run(f"DROP TRIGGER {_q(name)}")
            yield
            for _, sql in theirs:
                run(sql)
            run(f"DELETE FROM {_LOG}")
            run("COMMIT")
        except BaseException:
            run("ROLLBACK")
            raise

    def keep(self) -> None:
        """The application has made the change too. What it has drawn for itself, such as a key or the time, is taken over, so that both go on holding the same."""
        touched = list(dict.fromkeys((t, row) for _, t, _, row, *_ in self._written()))
        there, self._undone = {}, False
        with contextlib.suppress(sqlite3.Error), self._live.at_once():
            for t, row in touched:
                if (found := self._live.execute(f"SELECT * FROM {_q(t)} WHERE rowid = ?", (row,)).fetchone()) is not None:
                    there[t, row] = found
        new = {(t, row): found for (t, row), found in there.items() if self._db.execute(f"SELECT * FROM {_q(t)} WHERE rowid = ?", (row,)).fetchone() != found}
        if not new:
            self._db.execute(f"DELETE FROM {_LOG}")
            return
        with self._quietly():
            for (t, row), found in new.items():
                self._db.execute(f"DELETE FROM {_q(t)} WHERE rowid = ?", (row,))
            for (t, row), found in new.items():
                columns = [c for _, c, *_, hidden in self._db.execute(f"PRAGMA table_xinfo({_q(t)})").fetchall() if hidden != 1]
                kept = [(c, v) for c, v in zip(columns, found, strict=True) if c in self._columns[t]]
                self._db.execute(f"INSERT OR REPLACE INTO {_q(t)} (rowid, {', '.join(_q(c) for c, _ in kept)}) VALUES (?{', ?' * len(kept)})", (row, *(v for _, v in kept)))

    def take_back(self) -> None:
        written, self._undone = self._written(), True
        if not written:
            self._db.execute(f"DELETE FROM {_LOG}")
            return
        with self._quietly():
            touched = set()
            for _, name, _, _, _, _, _, back in reversed(written):
                touched.add(name)
                self._db.execute(back)
            for name in touched:                    # the next row must have the number it has in the application
                if name in self._sequence:
                    self._db.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = ?", (self._sequence[name], name))
                else:
                    self._db.execute("DELETE FROM sqlite_sequence WHERE name = ?", (name,))

    # -- whose it is ------------------------------------------------------------------------

    def _row(self, own: Own) -> str | None:
        """The key of this account. Somebody who joined later is found by what they sign in with."""
        if own.ref.startswith("p"):
            return own.ref[1:]
        if own.key not in self._known:
            t = self.plan.tables[self.plan.identity]
            columns = [c for c, kind in t.kinds.items() if kind in ("username", "email")]
            found = {str(k) for name in own.names for c in columns
                     for (k,) in self._db.execute(f"SELECT {_q(t.key)} FROM {_q(t.name)} WHERE {_q(c)} = ?", (name,))}
            if len(found) != 1:
                return None
            self._known[own.key] = found.pop()
        return self._known[own.key]

    def _staff_by(self, key: str | None) -> set[str]:
        """The columns that say of this account that it runs the site."""
        who = self.plan.tables[self.plan.identity]
        row = self._db.execute(f"SELECT {', '.join(map(_q, self._ranks))} FROM {_q(who.name)} WHERE CAST({_q(who.key)} AS TEXT) = ?", (key,)).fetchone() if self._ranks else None
        return {c for c, v in zip(self._ranks, row or (), strict=bool(row)) if _says_staff(c, v, self._staff)}

    def _owner(self, table: str, refs: dict, before: dict) -> str | None:
        for _ in range(12):
            if table not in self._way:
                return None
            column, to = self._way[table]
            if not column:
                key = refs.get(self.plan.tables[table].key)
                return self._first_of(to, key, before) if to else key
            key = refs.get(column)
            if key is None or to == self.plan.identity:
                return key
            there, table = self.plan.tables[to], to
            if (to, key) in before:                 # it was changed or deleted by the same request
                refs = before[to, key]
                continue
            columns = [there.key, *there.refs]
            row = self._db.execute(f"SELECT {', '.join(f'CAST({_q(c)} AS TEXT)' for c in columns)} FROM {_q(to)} WHERE CAST({_q(there.key)} AS TEXT) = ?", (key,)).fetchone()
            if row is None:
                return None
            refs = dict(zip(columns, row, strict=True))
        return None

    def _first_of(self, members: str, key: str | None, before: dict) -> str | None:
        """Of a household the one who stands for all of them, as in twin._owners. `before`: those who were in it until this request."""
        table, who, what = re.match(r"(\w+)\.(\w+)>(\w+)", members).groups()
        row = self._db.execute(f"SELECT CAST({_q(who)} AS TEXT) FROM {_q(table)} WHERE CAST({_q(what)} AS TEXT) = ? ORDER BY rowid LIMIT 1", (key,)).fetchone()
        return row[0] if row else before.get((table, "was in", key))

    def _stand_for(self, keys: set[str]) -> set[str]:
        """The ones who stand for the households of these people."""
        out = set()
        for table, who, what in (re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups() for t in self.plan.tables.values() if t.members):
            for key in keys:
                for (thing,) in self._db.execute(f"SELECT CAST({_q(what)} AS TEXT) FROM {_q(table)} WHERE CAST({_q(who)} AS TEXT) = ?", (key,)).fetchall():
                    out.add(self._first_of(f"{table}.{who}>{what}", thing, {}))
        return out - {None}

    def touched(self) -> list[Touch]:
        """What has been written down since `begin`."""
        read = lambda t, text: None if text is None else {c: v[1:] if v[:1] == "v" else None for c, v in zip(self._kept[t], text.split(_BETWEEN), strict=False)}
        rows = [(t, op, row, tuple(filter(None, (changed or "").split("\n"))), read(t, was), read(t, now))
                for _, t, op, row, changed, was, now, _ in self._written()]
        before: dict = {}
        for t, _, _, _, was, _ in rows:
            if was and t in self.plan.tables:
                before.setdefault((t, was.get(self.plan.tables[t].key)), was)
                for m in (m for m in (re.match(r"(\w+)\.(\w+)>(\w+)", x.members) for x in self.plan.tables.values()) if m and m[1] == t):
                    before.setdefault((t, "was in", was.get(m[3])), was.get(m[2]))
        who, out = self.plan.tables[self.plan.identity], []
        for t, op, row, changed, was, now in rows:
            if op == "update" and not changed:
                continue
            owners = {self._owner(t, x, before if x is was else {}) for x in (was, now) if x} if t in self.plan.tables else {None}
            rank = t == who.name and op != "delete" and bool(self._staff_by(now[who.key]) & set(self._ranks if op == "insert" else changed))
            out += [Touch(t, op, row, changed, o, rank) for o in owners]
        return out

    def not_theirs(self, touched: list[Touch], accounts: list[Own], path: str, through: list[Own] | tuple = ()) -> list[Touch]:
        """What of it this visitor may not change. `through`: the account of an assistant that asks for them. New rows in its name are its notes; its rank opens nothing."""
        notes = {k for own in through if (k := self._row(own)) is not None}
        touched = [x for x in touched if x.rank or x.op != "insert" or x.owner not in notes]
        mine = {k for own in accounts if (k := self._row(own)) is not None}
        mine |= self._stand_for(mine)
        joined = {x.owner for x in touched if x.table == self.plan.identity and x.op == "insert"}      # what comes with a new account is that account's
        wrong = [x for x in touched if x.rank or x.owner is not None and x.owner not in mine | joined]
        wrong = [x for x in wrong if x.rank or not any(t == x.table and (page is None or page.fullmatch(path)) and (c is None or x.op == "update" and set(x.columns) <= self._declared(path, t) | {c})
                                                       for t, c, page in self._may)]
        # an account of another rank got it before this request, or it would be in `touched`
        return [] if wrong and any(map(self._staff_by, mine)) and not any(x.rank and x.owner in mine for x in wrong) else wrong

    def only_theirs(self, touched: list[Touch], accounts: list[Own]) -> bool:
        """Is every row of it in this visitor's name, and none nobody's? A code to set a new password may lie in a table that does not say whose it is."""
        mine = {k for own in accounts if (k := self._row(own)) is not None}
        mine |= self._stand_for(mine)
        return bool(touched) and all(x.owner in mine and not x.rank for x in touched)

    def _declared(self, path: str, table: str) -> set[str]:
        """Columns of this table that everybody may change here, and the time of the change that comes with it."""
        named = {c for t, c, page in self._may if t == table and c and (page is None or page.fullmatch(path))}
        return named | {c for c in self.plan.tables[table].columns if re.search(r"updated|modified|changed", c, re.I)}

    def let_in(self, wrong: list[Touch], accounts: list[Own]) -> bool:
        """Asked when the copy is as it was before: is all of this in something they have been let into?"""
        if not self._members or any(x.rank for x in wrong):
            return False
        opened: dict[str, set[int]] = {}
        for own in accounts:
            if (key := self._row(own)) is not None:
                person = self._db.execute(f"SELECT {_q(self.plan.tables[self.plan.identity].key)} FROM {_q(self.plan.identity)} WHERE CAST({_q(self.plan.tables[self.plan.identity].key)} AS TEXT) = ?", (key,)).fetchone()
                for (t, _), found in let_in.rows(self._db, self.plan, self._members, person[0]).items() if person else ():
                    opened.setdefault(t, set()).update(found)
        return all(x.op != "insert" and x.row in opened.get(x.table, ()) for x in wrong)

    def close(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._db.close()
