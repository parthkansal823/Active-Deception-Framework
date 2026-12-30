"""
An application that keeps its data in PostgreSQL (semester 8)

    python -m adf.protect learn --start "... {port} ... {database}" --database postgresql://reader:...@db.example/shop

Everything else here reads and writes SQLite files, and goes on doing so. This module stands in between:

  the real server     is read once with pg_dump, which only reads, and never touched again
  a server of ours    is started for as long as the command runs, in a temporary folder, reachable from this computer only and with a password nobody is told. The dump is its template
  a mirror            is a SQLite file with the same tables, rows and references. Whose row is whose, what is private and what to put in its place is worked out on it
  a copy              is a database made from the template, with whatever a changed mirror says is different written into it

The application gets a role that owns its tables and nothing else. Judge and breach report send an attacker's requests again: a superuser could have COPY start programs on this computer.
"""

from __future__ import annotations

import atexit
import contextlib
import hashlib
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from adf.decoy.live import as_written, is_postgres, plain  # noqa: F401
from adf.decoy.twin import _q

#: The counters that number new rows, as if they were a table: they have to be the same in all copies as well.
COUNTERS = "(counters)"
_WHOLE, _FRACTION = {"int2", "int4", "int8", "oid"}, {"float4", "float8", "numeric"}


def programs() -> Path:
    """The folder with initdb, postgres and pg_dump. ADF_POSTGRES_BIN says where, if it is not a usual one."""
    known = [Path(x) for x in (os.environ.get("ADF_POSTGRES_BIN", ""), os.path.dirname(shutil.which("initdb") or "")) if x]
    known += sorted(Path("/usr/lib/postgresql").glob("*/bin"), key=lambda p: -int(p.parent.name) if p.parent.name.isdigit() else 0)
    for folder in known:
        if all((folder / x).exists() for x in ("initdb", "postgres", "pg_dump", "pg_ctl", "psql")):
            return folder
    raise RuntimeError("PostgreSQL's own programs are needed to make copies (initdb, postgres, pg_dump). Install the package postgresql, or say where they are: ADF_POSTGRES_BIN")


@dataclass
class Table:
    name: str
    columns: dict[str, str]                                     # column -> its type
    key: list[str]
    refs: list[tuple[str, str, str]] = field(default_factory=list)      # (column, table, column there)
    needed: set[str] = field(default_factory=set)
    generated: set[str] = field(default_factory=set)            # worked out by the database
    once: list[list[str]] = field(default_factory=list)         # columns that hold nothing twice
    listed: dict[str, list[str]] = field(default_factory=dict)  # column -> the only values it takes
    longest: dict[str, int] = field(default_factory=dict)

    def declared(self) -> str:
        """The same table for SQLite. Its row number is the key, or stands for it (`row_number`)."""
        whole = len(self.key) == 1 and self.columns[self.key[0]] in _WHOLE
        said = [f"{_q(c)} {'INTEGER' if t in _WHOLE else 'BOOLEAN' if t == 'bool' else 'REAL' if t in _FRACTION else 'BLOB' if t == 'bytea' else f'TEXT({self.longest[c]})' if c in self.longest else 'TEXT'}"
                + (" PRIMARY KEY" if whole and c == self.key[0] else " NOT NULL" if c in self.needed else "") for c, t in self.columns.items()]
        if self.key and not whole:
            said.append(f"PRIMARY KEY ({', '.join(map(_q, self.key))})")
        said += [f"UNIQUE ({', '.join(map(_q, columns))})" for columns in self.once]
        text = lambda v: "'" + v.replace("'", "''") + "'"
        said += [f"CHECK ({_q(c)} IN ({', '.join(map(text, values))}))" for c, values in self.listed.items()]          # `make_twin` leaves such a column as it is
        said += [f"FOREIGN KEY ({_q(c)}) REFERENCES {_q(t)} ({_q(there)})" for c, t, there in self.refs]
        return f"CREATE TABLE {_q(self.name)} ({', '.join(said)})"

    def row_number(self, row: tuple, seen: set[int]) -> int:
        """The same row has the same number in every copy, also where another copy has a row more."""
        at = [list(self.columns).index(c) for c in self.key]
        if len(at) == 1 and self.columns[self.key[0]] in _WHOLE:
            return row[at[0]]
        for again in range(1_000_000):          # without a key two rows may be the same
            n = int.from_bytes(hashlib.blake2b(repr(([row[i] for i in at] if at else row, again)).encode(), digest_size=8).digest()) >> 1
            if n not in seen:
                return n
        raise RuntimeError(f"too many equal rows in {self.name}")

    def written(self, column: str, value: object) -> object:
        return bool(value) if self.columns[column] == "bool" and value is not None else value if value is None or isinstance(value, bytes) else str(value)


def tables_of(conn) -> dict[str, Table]:
    """The tables one reaches without naming a schema."""
    out: dict[str, Table] = {}
    for table, column, kind, needed, generated in conn.execute("""
            SELECT c.relname, a.attname, t.typname, a.attnotnull, a.attgenerated <> '' FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid JOIN pg_type t ON t.oid = a.atttypid
            WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition AND a.attnum > 0 AND NOT a.attisdropped AND pg_table_is_visible(c.oid)
              AND c.relnamespace::regnamespace::text NOT IN ('pg_catalog', 'information_schema') ORDER BY c.relname, a.attnum""").fetchall():
        t = out.setdefault(table, Table(table, {}, []))
        t.columns[column] = kind
        t.needed |= {column} if needed else set()
        t.generated |= {column} if generated else set()
    for table, kind, columns, to, there in conn.execute("""
            SELECT c.relname, k.contype, ARRAY(SELECT attname::text FROM unnest(k.conkey) WITH ORDINALITY u(n, i) JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY i),
                   f.relname, ARRAY(SELECT attname::text FROM unnest(k.confkey) WITH ORDINALITY u(n, i) JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = u.n ORDER BY i)
            FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid LEFT JOIN pg_class f ON f.oid = k.confrelid WHERE k.contype IN ('p', 'f')""").fetchall():
        if table in out and kind == "p":
            out[table].key = list(columns)
        elif table in out and to in out and len(columns) == 1:
            out[table].refs.append((columns[0], to, there[0]))
    for table, columns in conn.execute("""
            SELECT c.relname, ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY u(n, k) JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = u.n ORDER BY k)
            FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid WHERE i.indisunique AND NOT i.indisprimary AND i.indpred IS NULL AND i.indexprs IS NULL""").fetchall():
        if table in out:
            out[table].once.append(list(columns))
    for table, column, values, longest in conn.execute("""
            SELECT c.relname, a.attname, ARRAY(SELECT enumlabel::text FROM pg_enum e WHERE e.enumtypid = a.atttypid ORDER BY enumsortorder),
                   CASE WHEN a.atttypid IN ('varchar'::regtype, 'bpchar'::regtype) AND a.atttypmod > 4 THEN a.atttypmod - 4 END
            FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid WHERE a.attnum > 0 AND NOT a.attisdropped""").fetchall():
        if table in out and column in out[table].columns:
            out[table].listed |= {column: list(values)} if values else {}
            out[table].longest |= {column: longest} if longest else {}
    for table, column, rule in conn.execute("""
            SELECT c.relname, a.attname, pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.conkey[1]
            WHERE k.contype = 'c' AND cardinality(k.conkey) = 1""").fetchall():
        if table in out and "= ANY (" in rule and (values := re.findall(r"'((?:[^']|'')*)'::", rule)):
            out[table].listed[column] = [v.replace("''", "'") for v in values]
    return out


class Store:
    """What is in one copy now. The judge compares copies with it and puts them right (adf/protect/site.py has the same for SQLite, adf/protect/mariadb.py for MariaDB)."""
    _as_they_lie = "ORDER BY ctid"

    def __init__(self, conn, tables: dict[str, Table]) -> None:
        self.conn, self.about = conn, tables
        conn.execute("SET session_replication_role = replica")          # no triggers, no references checked while rows are put right
        conn.execute("SET TIME ZONE 'UTC'")
        as_written(conn)

    def tables(self) -> list[str]:
        return [*self.about, COUNTERS]

    def version(self) -> tuple:
        """Another one after every change in any copy. Counters also move when the change is undone."""
        return self.conn.execute("SELECT pg_snapshot_xmax(pg_current_snapshot())::text").fetchone()[0], *self._counters().values()

    def _counters(self) -> dict[int, tuple]:
        names = [n for (n,) in self.conn.execute("SELECT quote_ident(schemaname) || '.' || quote_ident(sequencename) FROM pg_sequences ORDER BY 1").fetchall()]
        return {k: (n, *self.conn.execute(f"SELECT last_value, is_called FROM {n}").fetchone()) for k, n in enumerate(names)}

    def rows(self, tables: list[str] | None = None) -> dict[str, dict[int, tuple]]:
        out: dict[str, dict[int, tuple]] = {}
        for name in self.about if tables is None else tables:
            if name == COUNTERS:
                out[name] = self._counters()
                continue
            t, here = self.about[name], {}
            for row in self.conn.execute(f"SELECT {', '.join(map(_q, t.columns))} FROM {_q(name)} {self._as_they_lie}"):
                row = tuple(map(plain, row))
                here[t.row_number(row, here.keys())] = row
            out[name] = here
        return out

    def put(self, wrong: dict[tuple[str, int], tuple | None], whole: Callable[[str], dict[int, tuple]], touched: Iterable[str]) -> None:
        """These tables are to be as `whole` says. Every copy writes all of them again, also one with nothing wrong in it: PostgreSQL puts a changed row behind the others, and a
        list without ORDER BY would come out in another order in some copies."""
        touched = list(touched)
        with self._writing(touched):
            for name in touched:
                if name != COUNTERS:
                    self._write(self.about[name], whole(name).values())
            if COUNTERS in touched:
                self._count_from(whole(COUNTERS).values())

    def _writing(self, tables: list[str]) -> contextlib.AbstractContextManager:
        return self.conn.transaction()

    def _count_from(self, rows: Iterable[tuple]) -> None:
        for row in rows:
            self.conn.execute("SELECT setval(%s, %s, %s)", row)

    def _count_on(self, t: Table) -> None:
        """A new row must not get the number of one that is there."""
        for c in (c for c, kind in t.columns.items() if kind in _WHOLE):
            self.conn.execute("SELECT setval(s, greatest((SELECT max(%s) FROM %s), 1)) FROM (SELECT pg_get_serial_sequence(%%s, %%s) s) x WHERE s IS NOT NULL" % (_q(c), _q(t.name)), (_q(t.name), c))

    def _write(self, t: Table, rows: Iterable[tuple]) -> None:
        self.conn.execute(f"DELETE FROM {_q(t.name)}")
        given = [k for k, c in enumerate(t.columns) if c not in t.generated]
        names = list(t.columns)
        with self.conn.cursor().copy(f"COPY {_q(t.name)} ({', '.join(_q(names[k]) for k in given)}) FROM STDIN") as to:
            for row in rows:
                to.write_row([t.written(names[k], row[k]) for k in given])

    def become(self, mirror: Path, was: dict[str, dict[int, tuple]]) -> None:
        """Write into this copy what `mirror` says is different from the template."""
        with contextlib.closing(sqlite3.connect(mirror)) as conn, conn, self._writing(list(self.about)):
            for t in self.about.values():
                before = was[t.name]
                for c, n in t.longest.items():                  # JSON with invented values in it may be a little longer than the real one
                    conn.execute(f"UPDATE {_q(t.name)} SET {_q(c)} = substr({_q(c)}, 1, ?) WHERE length({_q(c)}) > ?", (n, n))
                now = {n: tuple(row) for n, *row in conn.execute(f"SELECT rowid, {', '.join(map(_q, t.columns))} FROM {_q(t.name)}")}
                if now == before:
                    continue
                self._write(t, [*(now[n] for n in before if n in now), *(row for n, row in now.items() if n not in before)])            # in the order they had
                if now.keys() - before.keys():
                    self._count_on(t)

    def mirror(self, to: str | Path) -> sqlite3.Connection:
        out = sqlite3.connect(to)
        for t in self.about.values():
            out.execute(t.declared())
        for name, rows in self.rows().items():
            names = list(self.about[name].columns)
            out.executemany(f"INSERT INTO {_q(name)} (rowid, {', '.join(map(_q, names))}) VALUES ({', '.join('?' * (len(names) + 1))})", [(n, *row) for n, row in rows.items()])
        out.commit()
        return out


class Server:
    """Ours, for as long as this program runs."""

    def __init__(self) -> None:
        import psycopg
        from adf.protect.site import free_ports
        self.psycopg, self.bin, self.folder = psycopg, programs(), Path(tempfile.mkdtemp(prefix="adf-pg-"))
        self.password, self.app_password, self.lock, self.made = secrets.token_hex(16), secrets.token_hex(16), threading.Lock(), 0
        self.templates: dict[int, tuple[dict[str, Table], dict]] = {}
        atexit.register(self.stop)
        told = self.folder / "told"
        told.touch(0o600), told.write_text(self.password)
        self._run("initdb", "-D", self.folder / "data", "-U", "adf_admin", "-A", "scram-sha-256", f"--pwfile={told}", "-E", "UTF8", "--locale=C.UTF-8", "--no-sync")
        self.port = free_ports(1)[0]
        settings = {"listen_addresses": "127.0.0.1", "port": self.port, "unix_socket_directories": self.folder, "fsync": "off", "synchronous_commit": "off", "full_page_writes": "off",
                    "max_connections": 600, "shared_buffers": "64MB", "autovacuum": "off", "jit": "off"}
        self._run("pg_ctl", "-D", self.folder / "data", "-w", "-l", self.folder / "log", "-o", " ".join(f"-c {k}={v}" for k, v in settings.items()), "start")
        with self.admin() as conn:
            conn.execute(f"CREATE ROLE app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{self.app_password}'")

    def _on(self, address: str) -> dict:
        """For `_run`: which database. The password is handed over where other users of this computer cannot see it, as they can see a command."""
        about = self.psycopg.conninfo.conninfo_to_dict(address)
        secret = {"PGPASSWORD": str(about.pop("password"))} if "password" in about else {}
        return {"on": self.psycopg.conninfo.make_conninfo(**about), "env": secret}

    def _run(self, program: str, *words, on: str = "", **more) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")} | {"LC_ALL": "C.UTF-8"} | more.pop("env", {})
        with tempfile.TemporaryFile() as said:               # pg_ctl leaves the server behind, which would keep a pipe open
            code = subprocess.run([self.bin / program, *map(str, words), *(["-w", "-d", on] if on else [])], stdout=more.pop("stdout", said), stderr=said, env=env, **more).returncode
            said.seek(0)
            text = said.read().decode("utf-8", "replace")
        if code:
            raise RuntimeError(f"{program}: {re.sub(r'://[^@/ ]*@', '://...@', text)[-600:]}")
        return text

    def admin(self, database: str = "postgres"):
        return self.psycopg.connect(f"postgresql://adf_admin:{self.password}@127.0.0.1:{self.port}/{database}", autocommit=True)

    def address(self, database: str) -> str:
        return f"postgresql://app:{self.app_password}@127.0.0.1:{self.port}/{database}"

    def template(self, real: str, mirror: Path) -> None:
        """The real database as it is now, as a template here, and its mirror. The mirror knows whose it is: its `user_version` is the template's number."""
        with self.lock:
            self.made += 1
            number = self.made
        name, dump = f"real_{number}", self.folder / f"{number}.sql"
        with dump.open("wb") as out:
            self._run("pg_dump", "--no-owner", "--no-acl", "--no-comments", "--no-publications", "--no-subscriptions", stdout=out, **self._on(real))
        with self.admin() as conn:
            conn.execute(f"CREATE DATABASE {name} OWNER app TEMPLATE template0")
        try:
            with self.admin(name) as conn:
                conn.execute("ALTER SCHEMA public OWNER TO app")
                for extension in re.findall(rb"^CREATE EXTENSION IF NOT EXISTS (\S+)", dump.read_bytes(), re.M):       # only an administrator may
                    conn.execute(f"CREATE EXTENSION IF NOT EXISTS {extension.decode()}")
            self._run("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", dump, **self._on(self.address(name)))
        finally:
            dump.unlink()
        with self.admin(name) as conn:
            tables = tables_of(conn)
            store = Store(conn, tables)
            with contextlib.closing(store.mirror(mirror)) as out:
                out.execute(f"PRAGMA user_version = {number}")
            self.templates[number] = tables, store.rows()

    def copy(self, mirror: Path) -> str:
        """A database for one copy of the application, with what this mirror holds. Its name."""
        with contextlib.closing(sqlite3.connect(mirror)) as conn:
            number = conn.execute("PRAGMA user_version").fetchone()[0]
        if number not in self.templates:
            raise RuntimeError(f"{mirror} was not made from a database of this server")
        name = f"copy_{secrets.token_hex(6)}"
        with self.lock, self.admin() as conn:                   # one at a time: a template must not be in use
            conn.execute(f"CREATE DATABASE {name} OWNER app TEMPLATE real_{number}")
        with contextlib.closing(self.store(name, number)) as opened:
            opened.become(mirror, self.templates[number][1])
        return name

    def store(self, name: str, number: int) -> Store:
        store = Store(self.admin(name), self.templates[number][0])
        store.close = store.conn.close
        return store

    def drop(self, name: str) -> None:
        with contextlib.suppress(self.psycopg.Error), self.admin() as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")

    def stop(self) -> None:
        if self.folder.exists():
            with contextlib.suppress(RuntimeError, OSError):
                self._run("pg_ctl", "-D", self.folder / "data", "-m", "immediate", "-w", "stop")
            shutil.rmtree(self.folder, ignore_errors=True)


_server: Server | None = None
_starting = threading.Lock()


def server() -> Server:
    global _server
    with _starting:
        if _server is None or not _server.folder.exists():
            _server = Server()
        return _server
