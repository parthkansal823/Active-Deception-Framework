"""
An application that keeps its data in MariaDB or MySQL (semester 8)

    python -m adf.protect learn --start "... {port} ..." --database mysql://reader:...@db.example/shop

As adf/protect/postgres.py: the real server is read once with mariadb-dump, a server of ours holds the copies for as long as the command runs, and a SQLite mirror is what everything else
works on. What is different here:

  a copy          MariaDB cannot copy a database, so every copy loads the dump again
  triggers        cannot be switched off for one connection. They are taken away while rows are put right, and put back
  what is new?    the server counts the rows it writes, all databases together
  the order       a table with a key lies in the order of the key. Only without one does a changed row that is written again move behind the others

The application gets a user who may do anything in its own database and nothing outside, so an injection made again here can neither read files (LOAD_FILE) nor write them (INTO OUTFILE).
"""

from __future__ import annotations

import atexit
import contextlib
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from adf.decoy.live import Connection, is_mariadb, whereabouts  # noqa: F401
from adf.decoy.twin import _q
from adf.protect import postgres
from adf.protect.postgres import Table

_BYTES = {"blob", "tinyblob", "mediumblob", "longblob", "binary", "varbinary"}
_WHOLE = {"tinyint", "smallint", "mediumint", "int", "bigint", "year", "bit"}
_FRACTION = {"float", "double", "decimal"}
_NEEDED = ("mariadbd", "mariadb-install-db", "mariadb-dump", "mariadb")


def programs() -> dict[str, Path]:
    """Where MariaDB's own programs are. ADF_MARIADB_BIN names the folder, if it is not a usual one."""
    said = Path(os.environ["ADF_MARIADB_BIN"]) if os.environ.get("ADF_MARIADB_BIN") else None
    folders = [said, said.parent / "sbin"] if said else [*map(Path, os.environ.get("PATH", "").split(os.pathsep)), Path("/usr/sbin"), Path("/usr/bin")]
    found = {name: next((f / name for f in folders if (f / name).exists()), None) for name in _NEEDED}
    if missing := [name for name, at in found.items() if at is None]:
        raise RuntimeError(f"MariaDB's own programs are needed to make copies, and {', '.join(missing)} cannot be found. Install the packages mariadb-server and mariadb-client, or say where they are: ADF_MARIADB_BIN")
    return found


def tables_of(conn: Connection) -> dict[str, Table]:
    out: dict[str, Table] = {}
    once: dict[tuple[str, str], list[str]] = defaultdict(list)
    here = "TABLE_SCHEMA = DATABASE()"
    for name, column, kind, whole_kind, empty, extra, longest in conn.execute(f"""
            SELECT c.TABLE_NAME, COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, EXTRA, CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS c JOIN information_schema.TABLES t USING (TABLE_SCHEMA, TABLE_NAME)
            WHERE c.{here} AND TABLE_TYPE = 'BASE TABLE' ORDER BY c.TABLE_NAME, ORDINAL_POSITION"""):
        t = out.setdefault(name, Table(name, {}, []))
        t.columns[column] = "int8" if kind in _WHOLE else "float8" if kind in _FRACTION else "bytea" if kind in _BYTES else "text"
        t.needed |= {column} if empty == "NO" else set()
        t.generated |= {column} if "GENERATED" in extra.upper() else set()
        if kind == "enum":
            t.listed[column] = [v.replace("''", "'") for v in re.findall(r"'((?:[^']|'')*)'", whole_kind)]
        if kind in ("varchar", "char") and longest:
            t.longest[column] = longest
    for name, index, column in conn.execute(f"SELECT TABLE_NAME, INDEX_NAME, COLUMN_NAME FROM information_schema.STATISTICS WHERE {here} AND NON_UNIQUE = 0 AND SUB_PART IS NULL ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX"):
        if name in out and index == "PRIMARY":
            out[name].key.append(column)
        elif name in out:
            once[name, index].append(column)
    for (name, _), columns in once.items():
        out[name].once.append(columns)
    for name, rule, column, to, there, many in conn.execute(f"""
            SELECT TABLE_NAME, CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME, COUNT(*) OVER (PARTITION BY TABLE_NAME, CONSTRAINT_NAME)
            FROM information_schema.KEY_COLUMN_USAGE WHERE {here} AND REFERENCED_TABLE_NAME IS NOT NULL AND REFERENCED_TABLE_SCHEMA = DATABASE()"""):
        if name in out and to in out and many == 1:
            out[name].refs.append((column, to, there))
    with contextlib.suppress(conn.Error):                       # MySQL keeps them elsewhere
        for name, rule in conn.execute("SELECT TABLE_NAME, CHECK_CLAUSE FROM information_schema.CHECK_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = DATABASE()"):
            if (m := re.fullmatch(r"\(*[`\"]?(\w+)[`\"]?\s+in\s+\(((?:'(?:[^']|'')*'|[,\s])*)\)+", rule.strip(), re.I)) and name in out and m[1] in out[name].columns:
                out[name].listed[m[1]] = [v.replace("''", "'") for v in re.findall(r"'((?:[^']|'')*)'", m[2])]
    return out


class Store(postgres.Store):
    """What is in one copy now."""
    _as_they_lie = ""

    def __init__(self, conn: Connection, tables: dict[str, Table]) -> None:
        self.conn, self.about = conn, tables
        conn.execute("SET foreign_key_checks = 0, unique_checks = 0")
        self.counted = [t for (t,) in conn.execute("SELECT TABLE_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND EXTRA LIKE '%auto_increment%' ORDER BY 1")]
        self.triggers: dict[str, list[tuple[str, str, str]]] = {}               # table -> (its name, how it was made, the mode it was made in)
        for name, table in conn.execute("SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() ORDER BY ACTION_ORDER").fetchall():
            _, mode, made, *_ = conn.execute(f"SHOW CREATE TRIGGER {_q(name)}").fetchone()
            self.triggers.setdefault(table, []).append((name, made, mode))

    def version(self) -> tuple:
        written = self.conn.execute("SHOW GLOBAL STATUS WHERE Variable_name IN ('Handler_write', 'Handler_update', 'Handler_delete')")
        return (*(int(n) for _, n in written), *self._counters().values())

    def _counters(self) -> dict[int, tuple]:
        now = dict(self.conn.execute("SELECT TABLE_NAME, AUTO_INCREMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()"))
        return {k: (t, now.get(t)) for k, t in enumerate(self.counted)}

    @contextlib.contextmanager
    def _writing(self, tables: list[str]):
        away = [x for t in tables for x in self.triggers.get(t, ())]
        for name, *_ in away:
            self.conn.execute(f"DROP TRIGGER {_q(name)}")
        try:
            with self.conn.transaction():
                yield
        finally:
            before = self.conn.execute("SELECT @@sql_mode").fetchone()[0]
            for _, made, mode in away:
                self.conn.execute("SET sql_mode = ?", (mode,))
                self.conn.execute(made)
            if away:
                self.conn.execute("SET sql_mode = ?", (before,))

    def _count_from(self, rows: Iterable[tuple]) -> None:
        for (table, to), (_, now) in zip(rows, self._counters().values(), strict=True):
            if to is not None and to != now:
                self._later.append(f"ALTER TABLE {_q(table)} AUTO_INCREMENT = {int(to)}")

    def _count_on(self, t: Table) -> None:
        """InnoDB does so by itself."""

    def put(self, wrong, whole, touched) -> None:
        self._later: list[str] = []                 # ALTER TABLE ends a transaction
        super().put(wrong, whole, touched)
        for said in self._later:
            self.conn.execute(said)

    def _write(self, t: Table, rows: Iterable[tuple]) -> None:
        self.conn.execute(f"DELETE FROM {_q(t.name)}")
        given = [k for k, c in enumerate(t.columns) if c not in t.generated]
        names = list(t.columns)
        self.conn.many(f"INSERT INTO {_q(t.name)} ({', '.join(_q(names[k]) for k in given)}) VALUES ({', '.join('?' * len(given))})", [[row[k] for k in given] for row in rows])


class Server:
    """Ours, for as long as this program runs."""

    def __init__(self) -> None:
        from adf.protect.site import free_ports
        self.bin, self.folder = programs(), Path(tempfile.mkdtemp(prefix="adf-my-"))
        self.password, self.app_password, self.lock, self.made = secrets.token_hex(16), secrets.token_hex(16), threading.Lock(), 0
        self.templates: dict[int, tuple[dict[str, Table], dict, Path]] = {}
        self.letters: dict[Path, tuple[str, str]] = {}          # of a dump: the character set and the order of letters
        atexit.register(self.stop)
        self.process, self.port = None, free_ports(1)[0]
        first = self.folder / "first.sql"
        first.touch(0o600)
        # a new server lets root in from this computer without a password, under several names, and sometimes somebody without a name
        first.write_text(f"DELETE FROM mysql.global_priv WHERE User = '' OR User = 'root' AND Host <> 'localhost';\nFLUSH PRIVILEGES;\nALTER USER root@localhost IDENTIFIED BY '{self.password}';\nCREATE USER adf_admin@'127.0.0.1' IDENTIFIED BY '{self.password}';\n"
                         f"GRANT ALL ON *.* TO adf_admin@'127.0.0.1' WITH GRANT OPTION;\nCREATE USER app@'127.0.0.1' IDENTIFIED BY '{self.app_password}';\n")
        base = self.bin["mariadb-install-db"].resolve().parent.parent
        self._run("mariadb-install-db", "--no-defaults", f"--basedir={base}", f"--datadir={self.folder / 'data'}", "--auth-root-authentication-method=normal", "--skip-test-db")
        with (self.folder / "log").open("w") as log:
            self.process = subprocess.Popen([self.bin["mariadbd"], "--no-defaults", f"--basedir={base}", f"--datadir={self.folder / 'data'}", f"--socket={self.folder / 's'}", f"--port={self.port}",
                                             f"--init-file={first}", "--bind-address=127.0.0.1", "--skip-name-resolve", "--local-infile=0", f"--secure-file-priv={self.folder / 'data'}", "--max-connections=600",
                                             "--innodb-flush-log-at-trx-commit=0", "--innodb-doublewrite=0", "--innodb-buffer-pool-size=64M", "--performance-schema=OFF", "--character-set-server=utf8mb4",
                                             "--log-bin-trust-function-creators=1"], stdout=log, stderr=subprocess.STDOUT)
        for _ in range(300):
            with contextlib.suppress(Connection.Error), contextlib.closing(self.admin("mysql")):
                first.unlink()
                return
            if self.process.poll() is not None:
                break
            time.sleep(.1)
        said = (self.folder / "log").read_text(errors="replace")[-600:]
        self.stop()
        raise RuntimeError(f"MariaDB did not start: {said}")

    def _run(self, program: str, *words, password: str = "", **more) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MYSQL", "MARIADB"))} | {"LC_ALL": "C.UTF-8"} | ({"MYSQL_PWD": password} if password else {})
        done = subprocess.run([self.bin[program], *map(str, words)], stdout=more.pop("stdout", subprocess.PIPE), stderr=subprocess.PIPE, env=env, **more)
        if done.returncode:
            raise RuntimeError(f"{program}: {(done.stderr or done.stdout or b'').decode('utf-8', 'replace')[-600:]}")
        return (done.stdout or b"").decode("utf-8", "replace")

    def admin(self, database: str) -> Connection:
        return Connection(f"mysql://adf_admin:{self.password}@127.0.0.1:{self.port}/{database}")

    def address(self, database: str) -> str:
        return f"mysql://app:{self.app_password}@127.0.0.1:{self.port}/{database}"

    def _new(self, name: str, dump: Path) -> None:
        with contextlib.closing(self.admin("mysql")) as conn:
            conn.execute(f"CREATE DATABASE {name} CHARACTER SET {self.letters[dump][0]} COLLATE {self.letters[dump][1]}")
            conn.execute(f"GRANT ALL ON {name}.* TO app@'127.0.0.1'")
        with dump.open("rb") as said:                           # by the application's own user: nothing in the dump can do more than it may
            self._run("mariadb", "--no-defaults", "-h127.0.0.1", f"-P{self.port}", "-uapp", "--default-character-set=utf8mb4", name, password=self.app_password, stdin=said)

    def template(self, real: str, mirror: Path) -> None:
        """The real database as it is now: a dump here, and its mirror. The mirror knows whose it is: its `user_version` is the number of the dump."""
        with self.lock:
            self.made += 1
            number = self.made
        name, dump, at = f"real_{number}", self.folder / f"{number}.sql", whereabouts(real)
        with contextlib.closing(Connection(real, read_only=True)) as conn:
            mode, *letters = conn.execute("SELECT @@global.sql_mode, @@character_set_database, @@collation_database").fetchone()
        with dump.open("wb") as out:
            self._run("mariadb-dump", "--no-defaults", f"-h{at['host']}", f"-P{at['port']}", f"-u{at['user']}", "--single-transaction", "--quick", "--skip-lock-tables", "--no-tablespaces", "--triggers", "--routines",
                      "--skip-comments", "--hex-blob", "--default-character-set=utf8mb4", at["database"], stdout=out, password=at["password"])
        text = dump.read_bytes()
        text = re.sub(rb"^(/\*!50003 CREATE\*/ )/\*!50017 DEFINER=[^*\n]*\*/", rb"\1", text, flags=re.M)               # triggers and functions belong to the application's user here
        text = re.sub(rb"^(/\*!50013 )DEFINER=\S+ ", rb"\1", text, flags=re.M)
        dump.write_bytes(re.sub(rb"^CREATE DEFINER=\S+ (FUNCTION|PROCEDURE|TRIGGER) ", rb"CREATE \1 ", text, flags=re.M))
        self.letters[dump] = letters[0], letters[1]
        with contextlib.closing(self.admin("mysql")) as conn:
            conn.execute("SET GLOBAL sql_mode = ?", (mode,))
        self._new(name, dump)
        with contextlib.closing(self.admin(name)) as conn:
            tables = tables_of(conn)
            store = Store(conn, tables)
            with contextlib.closing(store.mirror(mirror)) as out:
                out.execute(f"PRAGMA user_version = {number}")
            self.templates[number] = tables, store.rows(), dump
        self.drop(name)

    def copy(self, mirror: Path) -> str:
        """A database for one copy of the application, with what this mirror holds. Its name."""
        with contextlib.closing(sqlite3.connect(mirror)) as conn:
            number = conn.execute("PRAGMA user_version").fetchone()[0]
        if number not in self.templates:
            raise RuntimeError(f"{mirror} was not made from a database of this server")
        name = f"copy_{secrets.token_hex(6)}"
        self._new(name, self.templates[number][2])
        with contextlib.closing(self.store(name, number)) as opened:
            opened.become(mirror, self.templates[number][1])
        return name

    def store(self, name: str, number: int) -> Store:
        store = Store(self.admin(name), self.templates[number][0])
        store.close = store.conn.close
        return store

    def drop(self, name: str) -> None:
        with contextlib.suppress(Connection.Error), contextlib.closing(self.admin("mysql")) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {name}")

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.kill()                                 # nobody needs what is in it
            self.process.wait(10)
        shutil.rmtree(self.folder, ignore_errors=True)


_server: Server | None = None
_starting = threading.Lock()


def server() -> Server:
    global _server
    with _starting:
        if _server is None or _server.process is None or _server.process.poll() is not None:
            _server = Server()
        return _server
