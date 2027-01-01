"""A copy of somebody's application, started with a database of our choice."""

from __future__ import annotations

import contextlib
import glob
import itertools
import json
import os
import random
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import httpx

from adf.decoy.twin import Plan, _q, load_script
from adf.protect import mariadb, postgres

try:
    import fcntl
except ImportError:                             # Windows: nobody can tell there whether a copy's maker is still at work, so none is taken away
    fcntl = None

#: Folders an application only reads. They are linked and not copied, where the file system allows it.
_READ_ONLY = ("node_modules", ".venv", "venv", "vendor", "site-packages")
#: Read once. Every new visitor on every copy read them again, a third of the time of a retest, and all addresses are http://127.0.0.1.
CERTIFICATES = httpx.create_ssl_context()
#: Less than this, and it is the full disk that answers, and no longer the application. A repair that was right was refused for it (2027-01-01).
ROOM = 300 << 20


class NoRoom(OSError):
    """There is no room for the copies, so what they answer says nothing about the application."""


def room() -> None:
    folder = tempfile.gettempdir()
    if (left := shutil.disk_usage(folder).free) < ROOM:
        raise NoRoom(f"Only {left >> 20} MB are free in {folder}, where the copies are made. With a full disk they would answer wrongly, so nothing is said. Make some room, or name another folder: TMPDIR=...")


_swept = threading.Lock()


def left_behind() -> list[str]:
    """Takes away the copies of runs that were killed: whoever makes a copy holds a lock on it for as long as they live. Each of them may be hundreds of megabytes, and its application goes on running."""
    gone = []
    for maker in map(Path, glob.glob(f"{glob.escape(tempfile.gettempdir())}/adf-copy-*/maker")) if fcntl else ():
        home = maker.parent
        with contextlib.suppress(OSError), maker.open() as f:           # BlockingIOError: at work
            if home.stat().st_uid != os.getuid():
                continue
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for cwd in glob.glob("/proc/[0-9]*/cwd"):                   # started in the copy, each in a group of its own
                with contextlib.suppress(OSError):
                    if Path(os.readlink(cwd)).is_relative_to(home) and (group := os.getpgid(int(cwd.split("/")[2]))) != os.getpgrp():
                        os.killpg(group, signal.SIGKILL)
            subprocess.run(["rm", "-rf", str(home)], capture_output=True)
            gone.append(str(home))
    return gone


@dataclass
class Site:
    #: How to start it. {port}, {data} (a folder of its own) and {database} are filled in.
    start: str
    #: The file the application keeps its data in, now, or postgresql://user:password@host/name, or mysql://user:password@host/name. Read only.
    database: str
    #: The application's own folder, if it runs from there and keeps its data there: every copy gets one.
    folder: str = ""
    #: Where in {data} the application looks for its database. Default: where it is in `folder`, or directly in {data}.
    inside: str = ""
    environment: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.inside and not self.server:
            live, folder = Path(self.database).resolve(), Path(self.folder).resolve() if self.folder else None
            self.inside = str(live.relative_to(folder)) if folder and live.is_relative_to(folder) else live.name

    @property
    def server(self):
        """What this site keeps its data in, if that is no file: a module with a `server()` of ours for the copies."""
        return postgres if postgres.is_postgres(self.database) else mariadb if mariadb.is_mariadb(self.database) else None

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=1) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Site:
        return cls(**json.loads(path.read_text(encoding="utf-8")))

    def snapshot(self, to: Path) -> None:
        """The database as it is now, also while the application is writing."""
        if self.server:
            return self.server.server().template(self.database, to)
        with contextlib.closing(sqlite3.connect(f"{Path(self.database).resolve().as_uri()}?mode=ro", uri=True, timeout=10)) as a, contextlib.closing(sqlite3.connect(to)) as b:
            a.backup(b)


#: Below the ports a system gives to outgoing connections (Linux from 32768 on), or one of these could take a copy's port before the copy has started.
_PORTS = range(12_000, 26_000)
#: They are taken in blocks. The first port of a block is held as long as this process lives, which tells other processes of ours to take another block.
_BLOCK, _MOST_BLOCKS = 100, 10
_held: list[socket.socket] = []
_given = itertools.count()
_one_at_a_time = threading.Lock()


def _on_its_own() -> None:
    """A process made by `fork` begins as a copy of this one, and would go on with the ports of the same block."""
    global _given, _one_at_a_time
    for s in _held:
        s.close()                   # it stays held by the one we were copied from
    _held.clear()
    _given, _one_at_a_time = itertools.count(), threading.Lock()


if hasattr(os, "register_at_fork"):             # not on Windows, which has no `fork`
    os.register_at_fork(after_in_child=_on_its_own)


def _another_block() -> bool:
    starts = list(_PORTS[::_BLOCK])
    random.SystemRandom().shuffle(starts)
    for port in starts:
        s = socket.socket()
        try:
            s.bind(("", port))
        except OSError:
            s.close()
            continue
        _held.append(s)
        return True
    return False


def free_ports(n: int) -> list[int]:
    """Never one that another process of ours may be about to use, and none twice before this process has been through all of its blocks."""
    out: list[int] = []
    with _one_at_a_time:
        for _ in range(_BLOCK * _MOST_BLOCKS):
            block, k = divmod(next(_given), _BLOCK - 1)
            if block >= len(_held) and (len(_held) == _MOST_BLOCKS or not _another_block()) and not _held:
                break
            with contextlib.suppress(OSError), socket.socket() as s:
                s.bind(("", port := _held[block % len(_held)].getsockname()[1] + 1 + k))
                out.append(port)
            if len(out) == n:
                return out
    raise RuntimeError(f"no {n} free ports between {_PORTS[0]} and {_PORTS[-1]}")


def rows(database: Path | sqlite3.Connection, plan: Plan) -> dict[str, list]:
    if isinstance(database, sqlite3.Connection):
        return {t: sorted(map(repr, database.execute(f"SELECT * FROM {_q(t)}"))) for t, about in plan.tables.items() if about.personal}
    with contextlib.closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True, timeout=10)) as conn:
        return rows(conn, plan)


class Store:
    """The rows of one copy, to be read and put right while the application is running."""

    def __init__(self, database: Path) -> None:
        self.conn = sqlite3.connect(database, timeout=20, isolation_level=None, check_same_thread=False)
        self.conn.execute("PRAGMA synchronous = OFF")                   # nobody needs these copies after a crash
        self.close = self.conn.close

    def tables(self) -> list[str]:
        return [t for (t,) in self.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%'")]

    def version(self) -> int:
        return self.conn.execute("PRAGMA data_version").fetchone()[0]

    def rows(self, tables: list[str]) -> dict[str, dict[int, tuple]]:
        out = {}
        for t in tables:
            with contextlib.suppress(sqlite3.OperationalError):         # a table without rowid
                out[t] = {r: tuple(row) for r, *row in self.conn.execute(f"SELECT rowid, * FROM {_q(t)}")}
        return out

    def put(self, wrong: dict[tuple[str, int], tuple | None], whole, touched) -> None:
        """These rows are to be like this, or not to be there. (`whole` tables are for PostgreSQL, which does not keep rows in their places.)"""
        if not wrong:
            return
        conn = self.conn
        with contextlib.suppress(sqlite3.Error):
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("BEGIN IMMEDIATE")
            for t, r in sorted(wrong):
                conn.execute(f"DELETE FROM {_q(t)} WHERE rowid = ?", (r,))
            for (t, r), row in sorted(wrong.items(), key=lambda x: x[0]):
                if row is not None:
                    names = [c[1] for c in conn.execute(f"PRAGMA table_info({_q(t)})")]
                    conn.execute(f"INSERT OR REPLACE INTO {_q(t)} (rowid, {', '.join(map(_q, names))}) VALUES ({', '.join('?' * (len(row) + 1))})", (r, *row))
            conn.execute("COMMIT")


class Copy:
    """The application, running on a port of its own with `database` in place of its data."""

    def __init__(self, site: Site, database: Path, plan: Plan, port: int, home: Path | None = None) -> None:
        self.site, self.plan, self.port, self.url = site, plan, port, f"http://127.0.0.1:{port}"
        self.home = Path(home or tempfile.mkdtemp(prefix="adf-copy-"))
        self.data = self.home / "data"
        if _swept.acquire(blocking=False):                              # once in the life of a program, and never given back
            left_behind()
        self.home.mkdir(parents=True, exist_ok=True)
        self._maker = (self.home / "maker.new").open("w")
        if fcntl:
            fcntl.flock(self._maker, fcntl.LOCK_EX)
            (self.home / "maker.new").rename(self.home / "maker")       # with its lock: before that nobody takes it for left behind
        try:
            room()
            self._prepare(site, database, plan, port)
        except BaseException:
            self._away()
            raise

    def _prepare(self, site: Site, database: Path, plan: Plan, port: int) -> None:
        if site.folder:
            self._fill(Path(site.folder))
        self.data.mkdir(parents=True, exist_ok=True)
        self.name, more = "", {}
        if site.server:
            here = site.server.server()
            with contextlib.closing(sqlite3.connect(database)) as conn:
                self.number = conn.execute("PRAGMA user_version").fetchone()[0]
            self.name = here.copy(database)
            self.database = here.address(self.name)
            more = {"db_host": "127.0.0.1", "db_port": here.port, "db_user": "app", "db_password": here.app_password, "db_name": self.name}
        else:
            self.database = self.data / site.inside
            self.database.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(database, self.database)
        words = [w.format(port=port, data=self.data, database=self.database, **more) for w in shlex.split(site.start)]
        given = {k: v.format(port=port, data=self.data, database=self.database, **more) for k, v in site.environment.items()} if self.name else site.environment
        env = {k: v for k, v in os.environ.items() if not k.startswith("ADF_")} | {"PORT": str(port), "HOME": str(self.home)} | given
        self.log = self.home / "out.log"
        with self.log.open("w") as out:
            self.process = subprocess.Popen(words, cwd=self.data, env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            self._ready()
            with self.look() as conn:
                there = {t for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")}
                if gone := sorted({t for t, about in plan.tables.items() if about.personal} - there):
                    raise RuntimeError(f"this version keeps its data in other tables ({', '.join(gone[:4])} {'are' if len(gone) > 1 else 'is'} gone since it has started), so what is known of the old ones does not "
                                       "fit it. Learn it anew, and look for its holes there: `learn`, then `holes --practise`")
                anew = rows(conn, plan) != rows(database, plan)
            if anew and self.name:
                raise RuntimeError("the application changes its data whenever it starts, and that is provided for with SQLite only")
            if anew:                                                    # it makes its database anew whenever it starts
                with contextlib.closing(sqlite3.connect(self.database, timeout=20)) as conn:
                    conn.executescript(load_script(database, plan))
        except BaseException:
            self.stop()
            raise

    @contextlib.contextmanager
    def look(self):
        """What this copy holds now, to be read with SQLite. Open it again to see what has changed since."""
        if self.name:
            with contextlib.closing(self.store()) as here, contextlib.closing(here.mirror(":memory:")) as conn:
                yield conn
        else:
            with contextlib.closing(sqlite3.connect(self.database, timeout=10)) as conn:
                yield conn

    def store(self):
        """To compare its rows with another copy's, and to put them right."""
        return self.site.server.server().store(self.name, self.number) if self.name else Store(self.database)

    def _fill(self, folder: Path) -> None:
        self.data.mkdir(parents=True)
        for entry in folder.iterdir():
            if entry.name == ".git" or not self.site.server and entry.resolve() == Path(self.site.database).resolve():
                continue
            self._put(entry, self.data)
        for left in ("", "-wal", "-shm", "-journal") if self.site.inside else ():           # never the real data in a copy
            (self.data / (self.site.inside + left)).unlink(missing_ok=True)

    def _put(self, entry: Path, to: Path) -> None:
        """Copies it, with its times: a page that lists files shows them. What is only read is linked, also if it lies one or two folders further in: of Juice Shop that is 180 MB of 240."""
        if entry.name in _READ_ONLY and subprocess.run(["cp", "-rlp", str(entry), str(to)], capture_output=True).returncode == 0:
            return
        if entry.is_dir() and not entry.is_symlink() and entry.name not in _READ_ONLY and any(next(entry.glob(f"{deep}{name}"), None) for name in _READ_ONLY for deep in ("", "*/")):
            (to / entry.name).mkdir()
            for x in entry.iterdir():
                self._put(x, to / entry.name)
            shutil.copystat(entry, to / entry.name)
            return
        if (done := subprocess.run(["cp", "-rp", str(entry), str(to)], capture_output=True, text=True)).returncode:
            room()
            raise RuntimeError(f"{entry} could not be copied: {done.stderr[-400:]}")

    def _ready(self, seconds: float = 90) -> None:
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise RuntimeError(f"the application stopped at once: {self.log.read_text('utf-8', 'replace')[-800:]}")
            with contextlib.suppress(httpx.HTTPError):
                code = httpx.get(self.url + "/", timeout=5, trust_env=False, verify=CERTIFICATES).status_code
                if last == code and code < 500:
                    return
                last = code
            time.sleep(0.25)
        raise RuntimeError(f"no answer on port {self.port} within {seconds:.0f} seconds. Does the command use {{port}}?")

    def stop(self) -> None:
        for how in (signal.SIGTERM, signal.SIGKILL):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(self.process.pid, how)
            with contextlib.suppress(subprocess.TimeoutExpired):
                self.process.wait(8)
                break
        if self.name:
            self.site.server.server().drop(self.name)
        self._away()

    def _away(self) -> None:
        subprocess.run(["rm", "-rf", str(self.home)], capture_output=True)      # ten times as fast as shutil when several copies stop at once
        shutil.rmtree(self.home, ignore_errors=True)
        self._maker.close()
