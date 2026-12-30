"""
The application's own database while the application is running, opened for reading only (semester 8, `decoy.live_database`).

A SQLite file, postgresql://user:password@host/name, or mysql://user:password@host/name (MariaDB as well). Whoever asks (adf/proxy/shared.py, adf/decoy/let_in.py) asks in SQLite's words and gets the
same answers from all. Three things differ:

  what is new?     SQLite counts changes (`PRAGMA data_version`). PostgreSQL says which transactions a reader sees, and that is another one after every change. MariaDB says how far its journal has got
  row numbers      SQLite has them. PostgreSQL knows where a row lies (`ctid`), which holds as long as nobody writes, so everything that belongs together is read in one transaction. In MariaDB the key stands for it
  waiting          a file answers in microseconds, a server may not answer at all: `remote` says that it must not be asked while others wait

Errors are sqlite3.Error from all of them. A lost connection is opened again at the next question.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
import urllib.parse
from decimal import Decimal
from pathlib import Path


def is_postgres(database: str) -> bool:
    return str(database).startswith(("postgresql://", "postgres://"))


def is_mariadb(database: str) -> bool:
    return str(database).startswith(("mysql://", "mariadb://"))


def open_live(database: str, setting: str) -> SqliteFile | PostgresServer | MariaServer:
    if is_postgres(database) or is_mariadb(database):
        try:
            return PostgresServer(database) if is_postgres(database) else MariaServer(database)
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


# -- MariaDB and MySQL -----------------------------------------------------------------------

def whereabouts(address: str) -> dict:
    at = urllib.parse.urlsplit(address)
    return {"host": at.hostname or "127.0.0.1", "port": at.port or 3306, "user": urllib.parse.unquote(at.username or ""), "password": urllib.parse.unquote(at.password or ""), "database": at.path.strip("/")}


class Connection:
    """To MariaDB, asked in SQLite's words: names in "quotes" and ? for a value. Dates and JSON come as the text an application gets too."""
    Error = sqlite3.OperationalError

    def __init__(self, address: str, read_only: bool = False) -> None:
        import pymysql
        from pymysql.constants import FIELD_TYPE as F
        self._pymysql = pymysql
        read = pymysql.converters.encoders | dict.fromkeys((F.TINY, F.SHORT, F.LONG, F.LONGLONG, F.INT24, F.YEAR), int) | dict.fromkeys((F.FLOAT, F.DOUBLE, F.DECIMAL, F.NEWDECIMAL), float)
        with self._as_sqlite():
            self._conn = pymysql.connect(**whereabouts(address), charset="utf8mb4", autocommit=True, connect_timeout=3, read_timeout=60, conv=read | {F.BIT: lambda b: int.from_bytes(b)}, program_name="adf")
        self.execute("SET sql_mode = 'ANSI_QUOTES,NO_AUTO_VALUE_ON_ZERO,NO_BACKSLASH_ESCAPES', time_zone = '+00:00'")
        if read_only:
            self.execute("SET SESSION TRANSACTION READ ONLY")

    @contextlib.contextmanager
    def _as_sqlite(self):
        try:
            yield
        except (self._pymysql.Error, OSError) as e:
            raise self.Error(str(e)) from None

    @staticmethod
    def _said(sql: str) -> str:
        return sql.replace("%", "%%").replace("?", "%s")

    def execute(self, sql: str, values=()) -> _Rows:
        with self._as_sqlite(), self._conn.cursor() as c:
            c.execute(self._said(sql) if values else sql, tuple(values) or None)
            return _Rows(c.fetchall())

    def many(self, sql: str, rows: list) -> None:
        with self._as_sqlite(), self._conn.cursor() as c:
            if rows:
                c.executemany(self._said(sql), rows)

    @contextlib.contextmanager
    def transaction(self, how: str = ""):
        self.execute(f"START TRANSACTION {how}")
        try:
            yield
        except BaseException:
            with contextlib.suppress(self.Error):
                self.execute("ROLLBACK")
            raise
        self.execute("COMMIT")

    @property
    def open(self) -> bool:
        return self._conn.open

    def close(self) -> None:
        with contextlib.suppress(self._pymysql.Error):
            self._conn.close()


class MariaServer:
    remote = True

    def __init__(self, database: str) -> None:
        self._address, self._conn, self._in_here = database, None, None
        self._open()

    def _open(self) -> Connection:
        if self._conn is None or not self._conn.open:
            self._conn, self._keys = Connection(self._address, read_only=True), {}
            for said in ("max_statement_time = 5", "max_execution_time = 5000"):            # the one is MariaDB's, the other MySQL's
                with contextlib.suppress(sqlite3.Error):
                    self._conn.execute(f"SET SESSION {said}")
        return self._conn

    def version(self) -> object:
        """The journal also grows when a change that was made before becomes visible to others. The other numbers are for tables without a journal."""
        if self._in_here is not None:
            return self._in_here
        return tuple(self._open().execute("SHOW GLOBAL STATUS WHERE Variable_name IN ('Innodb_lsn_current', 'Innodb_redo_log_current_lsn', 'Handler_write', 'Handler_update', 'Handler_delete')"))

    @contextlib.contextmanager
    def at_once(self):
        """Nothing changes for us in here. What is new is asked first: whatever is written in between is then read twice, and not missed."""
        now = self.version()
        with self._open().transaction("WITH CONSISTENT SNAPSHOT, READ ONLY"):
            self._in_here = now
            try:
                yield
            finally:
                self._in_here = None

    def _row(self, table: str) -> str:
        """What stands for the number of a row: its key, or without one all that is in it."""
        if table not in self._keys:
            columns = self._open().execute("SELECT COLUMN_NAME, COLUMN_KEY FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION", (table,))
            some = ['"' + c.replace('"', '""') + '"' for c, key in columns if key == "PRI"] or ['"' + c.replace('"', '""') + '"' for c, _ in columns]
            self._keys[table] = some[0] if len(some) == 1 else f"CONCAT_WS(0x1f, {', '.join(some)})"
        return self._keys[table]

    def execute(self, sql: str, values=()) -> _Rows:
        if (table := re.search(r'\bFROM "((?:[^"]|"")+)"', sql)) and "rowid" in sql:
            row = self._row(table[1].replace('""', '"'))
            sql = re.sub(r'"rowid"|\browid\b', lambda _: row, sql)
        return self._open().execute(re.sub(r"\bAS TEXT\)", "AS CHAR)", sql), values)
