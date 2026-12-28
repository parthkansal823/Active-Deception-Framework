"""
The live decoy: a database that really is injectable, and really is fake.

WHY. The decoy answered every quoted search with an invented error, including payloads
that return rows on the real site. An attacker whose injection had just worked saw it
stop working at the moment of the divert, and left with nothing for us to watch.

WHAT. The search box runs the target's own vulnerable query against an in-memory SQLite
database with the target's own schema. Same engine and same statement, so errors, row
counts and UNION column rules match because they are the same thing, not an imitation.

One world, one truth: every page of the live decoy reads the same rows the SQL does, so
a table dump agrees with /profile, /records and /directory.

WHAT IS REAL IN IT, exhaustively:
  * public notices, which the home page shows to anyone without a login;
  * facts this session was already shown on the real site (adf/decoy/observed.py);
  * the password of the account this session itself signed in with, as its hash.
Everything else is generated. In particular the decoy no longer accepts the real
password of an account the visitor had not already signed in to. The semester 7 decoy
accepted all twelve, so a password-guessing attacker could go on finding valid real
credentials after being caught.

KNOWN TELL: `pragma_database_list` shows an empty file name for an in-memory database.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import OrderedDict
from typing import Any

from adf.decoy.credential import honey_password
from adf.decoy.notebook import FactNotebook
from adf.decoy.observed import apply_overlay
from adf.decoy.world import _FIRST, gen_notes, gen_record, gen_user
from target_app.db import DatabaseError
from target_app.seed import NOTICES, SCHEMA_SQL, USERS as _REAL_USERS, password_hash

POPULATED_USERS = 24
POPULATED_RECORDS = 60
#: An injected query may be made arbitrarily slow. It is cut off here, so it can hold up
#: only the decoy, and only this long.
QUERY_SECONDS = 2.0
_CACHED_WORLDS = 32

_REAL = {u[0]: (uid, u) for uid, u in enumerate(_REAL_USERS, start=1)}


class World:
    """The fake organisation as ONE session sees it."""

    def __init__(self, notebook: FactNotebook, seed: int, overlay: dict[str, dict[int, dict]]) -> None:
        self.seed = seed
        account = overlay.get("account", {}).get(0, {})
        self.account = account.get("username") if account.get("username") in _REAL else ""
        # A visitor who has seen the staff directory knows how many people there are.
        listed = overlay.get("listing", {}).get(0, {}).get("users")
        count = int(listed) if listed else POPULATED_USERS

        seen = {uid: dict(f) for uid, f in overlay.get("user", {}).items()}
        self._merge_known_names(seen, account.get("known", []))
        ids = sorted({*range(1, count + 1), *seen})
        self.users = {u["id"]: self._user(u, seen.get(u["id"], {}))
                      for u in notebook.get_many_or_generate("user", ids, gen_user)}

        observed_records = overlay.get("record", {})
        ids = sorted({*range(1, POPULATED_RECORDS + 1), *observed_records})
        self.records = {}
        for rec in notebook.get_many_or_generate("record", ids, gen_record):
            rec = apply_overlay("record", rec, overlay)
            if rec["owner_id"] not in self.users:
                rec = {**rec, "owner_id": (int(rec["owner_id"]) - 1) % count + 1}
            self.records[rec["id"]] = rec

        self.notices = [{"id": n, "title": title, "body": body, "posted_at": f"2026-08-{n:02d}"}
                        for n, (title, body) in enumerate(NOTICES, start=1)]
        self._lock = threading.Lock()
        self._conn = self._build()

    # -- who the fake people are ---------------------------------------------

    def _merge_known_names(self, seen: dict[int, dict], known: list[str]) -> None:
        """The real login form confirms which usernames exist. Those names must still
        exist here -- as NAMES only; the person behind each stays invented."""
        for name in known:
            if name not in _REAL or name == self.account:
                continue
            uid = _REAL[name][0]
            initial, _, surname = name.partition(".")
            first = next((f for f in _FIRST if f[0].lower() == initial), "Sam")
            full = f"{first} {surname.title()}" if surname else name.replace("_", " ").title()
            entry = seen.setdefault(uid, {})
            entry.setdefault("full_name", full)
            entry["username"] = name
        if self.account:
            uid, (name, _, role, full_name, department) = _REAL[self.account]
            seen[uid] = {**seen.get(uid, {}), "username": name, "role": role,
                         "full_name": full_name, "department": department}

    def _user(self, base: dict, seen: dict) -> dict:
        user = {**base, "notes": gen_notes(self.seed, base["id"]), **seen}
        if "username" not in seen:
            if "email" in seen:
                user["username"] = seen["email"].split("@")[0]
            elif "full_name" in seen:
                first, _, last = seen["full_name"].partition(" ")
                user["username"] = f"{first[:1]}.{last}".lower().replace("'", "").replace(" ", "")
        if "email" not in seen:
            user["email"] = f"{user['username']}@northbridge-internal.example"
        return user

    def password(self, uid: int) -> str:
        if self.account and _REAL[self.account][0] == uid:
            return _REAL[self.account][1][1]
        return honey_password(self.seed, uid)

    def by_username(self, username: str) -> dict | None:
        return next((u for u in self.users.values() if u["username"] == username), None)

    # -- the database --------------------------------------------------------

    def _build(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(SCHEMA_SQL)
        conn.executemany("INSERT INTO users VALUES (?,?,?,?,1)", [
            (u["id"], u["username"], password_hash(self.password(u["id"])), u["role"])
            for u in self.users.values()])
        conn.executemany("INSERT INTO profiles VALUES (?,?,?,?,?,?,?,?)", [
            (u["id"], u["id"], u["full_name"], u["email"], u["phone"], u["department"],
             u["location"], u["notes"]) for u in self.users.values()])
        conn.executemany("INSERT INTO records VALUES (?,?,?,?,?,?,?)", [
            (r["id"], r["owner_id"], r["title"], r["body"], r["amount"], r["classification"],
             r["created_at"]) for r in self.records.values()])
        conn.executemany("INSERT INTO notices VALUES (?,?,?,?)", [
            (n["id"], n["title"], n["body"], n["posted_at"]) for n in self.notices])
        conn.commit()
        conn.execute("PRAGMA query_only = ON")
        return conn

    def query_raw(self, sql: str) -> list[dict[str, Any]]:
        """Run an injected statement. Same contract as `target_app.db.query_raw`."""
        with self._lock:
            deadline = time.monotonic() + QUERY_SECONDS
            self._conn.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
            try:
                return [dict(r) for r in self._conn.execute(sql).fetchall()]
            except Exception as exc:
                raise DatabaseError(str(exc), backend="sqlite") from exc
            finally:
                self._conn.set_progress_handler(None, 0)

    def close(self) -> None:
        self._conn.close()


class LiveDecoy:
    """Worlds by what the session has seen. Building one takes a few milliseconds, so
    the recent ones are kept."""

    def __init__(self, notebook: FactNotebook, seed: int) -> None:
        self.notebook, self.seed = notebook, seed
        self._worlds: OrderedDict[str, World] = OrderedDict()
        self._lock = threading.Lock()

    def world(self, overlay: dict[str, dict[int, dict]]) -> World:
        account = {k: v for k, v in overlay.get("account", {}).get(0, {}).items()
                   if k != "failed_logins"}
        key = json.dumps({**overlay, "account": account}, sort_keys=True)
        with self._lock:
            world = self._worlds.get(key)
            if world is None:
                world = self._worlds[key] = World(self.notebook, self.seed, overlay)
                if len(self._worlds) > _CACHED_WORLDS:
                    self._worlds.popitem(last=False)      # closed when its last user is done
            self._worlds.move_to_end(key)
            return world
