"""
The application's own database while the application is running, opened for reading only (semester 8, `decoy.live_database`).

A SQLite file, or postgresql://user:password@host/name. Whoever asks (adf/proxy/shared.py, adf/decoy/let_in.py) asks in SQLite's words and gets the same answers from both. Three things differ:

  what is new?     SQLite counts changes (`PRAGMA data_version`). PostgreSQL says which transactions a reader sees, and that is another one after every change
  row numbers      SQLite has them. PostgreSQL knows where a row lies (`ctid`), which holds as long as nobody writes, so everything that belongs together is read in one transaction
  waiting          a file answers in microseconds, a server may not answer at all: `remote` says that it must not be asked while others wait

Errors are sqlite3.Error from both. A lost connection is opened again at the next question.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
from decimal import Decimal
from pathlib import Path


def is_postgres(database: str) -> bool:
    return str(database).startswith(("postgresql://", "postgres://"))


def open_live(database: str, setting: str) -> SqliteFile | PostgresServer:
    if is_postgres(database):
        try:
            return PostgresServer(database)
        except sqlite3.Error as e:
            raise ValueError(f"{setting} needs decoy.live_database, and that server does not let us in: {e}") from None
    if not Path(database).is_file():
        raise ValueError(f"{setting} needs decoy.live_database, and {database!r} is no file")
    return SqliteFile(database)


def as_written(conn) -> None:
    """From now on this connection to PostgreSQL gives an address, a date, JSON or a list as the text an application gets too. Numbers, yes or no, and bytes stay what they are."""
    from psycopg.adapt import Loader

    class Text(Loader):
        def load(self, data):
            return bytes(data).decode("utf-8")

    class Padded(Text):
        def load(self, data):
            return super().load(data).rstrip(" ")
    for kind in conn.adapters.types:
        if kind.name not in ("int2", "int4", "int8", "oid", "float4", "float8", "numeric", "bool", "bytea"):
            conn.adapters.register_loader(kind.oid, Padded if kind.name == "bpchar" else Text)
        if kind.array_oid:
            conn.adapters.register_loader(kind.array_oid, Text)


def plain(v: object) -> object:
    """As SQLite would have it."""
    return int(v) if isinstance(v, bool) else float(v) if isinstance(v, Decimal) else v


class SqliteFile:
    remote = False

    def __init__(self, database: str) -> None:
        self._db = sqlite3.connect(f"{Path(database).resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False, timeout=2)
        self.execute = self._db.execute

    def version(self) -> object:
        return self._db.execute("PRAGMA data_version").fetchone()[0]

    def at_once(self) -> contextlib.AbstractContextManager:
        return contextlib.nullcontext()


class _Rows(list):
    def fetchall(self) -> list:
        return self

    def fetchone(self):
        return self[0] if self else None


class PostgresServer:
    remote = True

    def __init__(self, database: str) -> None:
        import psycopg
        self._psycopg, self._address, self._conn = psycopg, database, None
        self._open()

    def _open(self):
        if self._conn is not None and not self._conn.closed:
            return self._conn
        p = self._psycopg
        try:
            conn = p.connect(self._address, autocommit=True, connect_timeout=3, application_name="adf (reads only)")
            conn.read_only, conn.isolation_level = True, p.IsolationLevel.REPEATABLE_READ             # of every `at_once`
            for said in ("default_transaction_read_only = on", "statement_timeout = '5s'", "timezone = 'UTC'"):
                conn.execute(f"SET {said}")
        except p.Error as e:
            raise sqlite3.OperationalError(str(e)) from None

        as_written(conn)
        self._conn = conn
        return conn

    def version(self) -> object:
        return self.execute("SELECT txid_current_snapshot()::text").fetchone()[0]

    @contextlib.contextmanager
    def at_once(self):
        """Nothing changes for us in here."""
        try:
            with self._open().transaction():
                yield
        except self._psycopg.Error as e:
            raise sqlite3.OperationalError(str(e)) from None

    def execute(self, sql: str, values=()) -> _Rows:
        said = re.sub(r'"rowid"|\browid\b', "ctid", sql).replace("%", "%%").replace("?", "%s")
        try:
            return _Rows(tuple(map(plain, row)) for row in self._open().execute(said, tuple(values)))
        except self._psycopg.Error as e:
            raise sqlite3.OperationalError(str(e)) from None
