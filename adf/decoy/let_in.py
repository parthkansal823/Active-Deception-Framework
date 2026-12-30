"""
Whom people have let into something of theirs (semester 8, `decoy.member_rows`).

A project is shared by a row in a table that names a person and a project. Whoever stands there sees the project and what is in it, although none of it is
their own, and whoever owns the project sees what the others write in it.

    decoy.member_rows     users_projects.user_id>project_id

What is in it: every row that refers to the project, every row that refers to one of those, and so on. A row that one of them points AT is seen too, a label on a task,
but not what else hangs on it: the same label may be on somebody else's task. Of the people in there, the names and nothing more. An address, a telephone number, a password
or a token is never opened by this.
"""

from __future__ import annotations

import re
import sqlite3

from adf.decoy.twin import Plan, _q

OPENED = ("text", "number", "path", "mixed", "name", "username", "json")
_RULE = re.compile(r"(\w+)\.(\w+)>(\w+)")


def rules(text: str, plan: Plan) -> list[tuple[str, str, str]]:
    out = []
    for one in filter(None, (r.strip() for r in text.split(","))):
        m = _RULE.fullmatch(one)
        t = plan.tables.get(m[1]) if m else None
        if t is None or t.refs.get(m[2]) != plan.identity or t.refs.get(m[3], plan.identity) == plan.identity:
            raise ValueError(f"decoy.member_rows: {one!r} is not table.person>thing, with a column that refers to a person and one that refers to something else")
        out.append(m.groups())
    return out


def _of(conn: sqlite3.Connection, table: str, columns: list[str], where: str, keys) -> list[tuple]:
    keys, out = list(keys), []
    for i in range(0, len(keys), 500):
        some = keys[i:i + 500]
        out += conn.execute(f"SELECT {', '.join(map(_q, columns))} FROM {_q(table)} WHERE {_q(where)} IN ({', '.join('?' * len(some))})", some).fetchall()
    return out


def things(conn: sqlite3.Connection, plan: Plan, rule: tuple[str, str, str], person) -> set:
    """The keys of what this person has been let into by others."""
    table, who, what = rule
    return {k for (k,) in _of(conn, table, [what], who, [person]) if k is not None}


def rows(conn: sqlite3.Connection, plan: Plan, member: list[tuple[str, str, str]], person) -> dict[tuple[str, str], set[int]]:
    """(table, column) -> the rows in which this person may read it, because somebody let them in, or because it stands in something of theirs."""
    seen: dict[str, set[int]] = {}
    people, pointed = set(), {}
    for rule in member:
        top = plan.tables[plan.tables[rule[0]].refs[rule[2]]]
        keys = things(conn, plan, rule, person)
        if owner := next((c for c, to in top.refs.items() if to == plan.identity), None):
            keys |= {k for (k,) in _of(conn, top.name, [top.key], owner, [person])}
        todo, been = [(top, top.key, keys)], {}
        while todo:
            t, column, values = todo.pop()
            values = values - been.setdefault((t.name, column), set())
            if not values:
                continue
            been[t.name, column] |= values
            refs = [c for c in t.refs if t.refs[c] in plan.tables]
            found = _of(conn, t.name, ["rowid", t.key, *refs], column, values)
            seen.setdefault(t.name, set()).update(r[0] for r in found)
            for i, c in enumerate(refs, start=2):
                to, at = t.refs[c], {r[i] for r in found if r[i] is not None}
                if to == plan.identity:
                    people |= at
                elif c != column:
                    pointed.setdefault(to, set()).update(at)
            todo += [(child, c, {r[1] for r in found}) for child in plan.tables.values() if child.name not in (t.name, plan.identity) for c, to in child.refs.items() if to == t.name]
    for table, keys in pointed.items():
        if plan.tables[table].personal:
            seen.setdefault(table, set()).update(r for (r,) in _of(conn, table, ["rowid"], plan.tables[table].key, keys))
    out = {(t, c): found for t, found in seen.items() if plan.tables[t].personal for c, kind in plan.tables[t].kinds.items() if kind in OPENED}
    me = plan.tables[plan.identity]
    named = {r for (r,) in _of(conn, me.name, ["rowid"], me.key, people)}
    return {k: v for k, v in out.items() if v} | {(me.name, c): named for c, kind in me.kinds.items() if kind in ("name", "username") and named}
