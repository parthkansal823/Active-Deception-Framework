"""A copy of somebody's application, started with a database of our choice."""

from __future__ import annotations

import contextlib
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
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import httpx

from adf.decoy.twin import Plan, _q, load_script

#: Folders an application only reads. They are linked and not copied, where the file system allows it.
_READ_ONLY = ("node_modules", ".venv", "venv", "vendor", "site-packages")


@dataclass
class Site:
    #: How to start it. {port}, {data} (a folder of its own) and {database} are filled in.
    start: str
    #: The file the application keeps its data in, now. Read only.
    database: str
    #: The application's own folder, if it runs from there and keeps its data there: every copy gets one.
    folder: str = ""
    #: Where in {data} the application looks for its database. Default: where it is in `folder`, or directly in {data}.
    inside: str = ""
    environment: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.inside:
            live, folder = Path(self.database).resolve(), Path(self.folder).resolve() if self.folder else None
            self.inside = str(live.relative_to(folder)) if folder and live.is_relative_to(folder) else live.name

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=1) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Site:
        return cls(**json.loads(path.read_text(encoding="utf-8")))

    def snapshot(self, to: Path) -> None:
        """The database as it is now, also while the application is writing."""
        with contextlib.closing(sqlite3.connect(f"{Path(self.database).resolve().as_uri()}?mode=ro", uri=True, timeout=10)) as a, contextlib.closing(sqlite3.connect(to)) as b:
            a.backup(b)


#: Below the ports a system gives to outgoing connections (Linux from 32768 on), or one of these could take a copy's port before the copy has started.
_PORTS = range(12_000, 26_000)
_next = itertools.count(random.SystemRandom().randrange(len(_PORTS)))


def free_ports(n: int) -> list[int]:
    """No port is given twice before all have been, and another process begins somewhere else."""
    out: list[int] = []
    for k in itertools.islice(_next, len(_PORTS)):
        if len(out) == n:
            break
        with contextlib.suppress(OSError), socket.socket() as s:
            s.bind(("", port := _PORTS[k % len(_PORTS)]))
            out.append(port)
    if len(out) < n:
        raise RuntimeError(f"no {n} free ports between {_PORTS[0]} and {_PORTS[-1]}")
    return out


def rows(database: Path, plan: Plan) -> dict[str, list]:
    with contextlib.closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True, timeout=10)) as conn:
        return {t: sorted(map(repr, conn.execute(f"SELECT * FROM {_q(t)}"))) for t, about in plan.tables.items() if about.personal}


class Copy:
    """The application, running on a port of its own with `database` in place of its data."""

    def __init__(self, site: Site, database: Path, plan: Plan, port: int, home: Path | None = None) -> None:
        self.site, self.plan, self.port, self.url = site, plan, port, f"http://127.0.0.1:{port}"
        self.home = Path(home or tempfile.mkdtemp(prefix="adf-copy-"))
        self.data = self.home / "data"
        if site.folder:
            self._fill(Path(site.folder))
        self.data.mkdir(parents=True, exist_ok=True)
        self.database = self.data / site.inside
        self.database.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(database, self.database)
        words = [w.format(port=port, data=self.data, database=self.database) for w in shlex.split(site.start)]
        env = {k: v for k, v in os.environ.items() if not k.startswith("ADF_")} | {"PORT": str(port), "HOME": str(self.home)} | site.environment
        self.log = self.home / "out.log"
        with self.log.open("w") as out:
            self.process = subprocess.Popen(words, cwd=self.data, env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            self._ready()
            if rows(self.database, plan) != rows(database, plan):       # it makes its database anew whenever it starts
                with contextlib.closing(sqlite3.connect(self.database, timeout=20)) as conn:
                    conn.executescript(load_script(database, plan))
        except BaseException:
            self.stop()
            raise

    def _fill(self, folder: Path) -> None:
        self.data.mkdir(parents=True)
        for entry in folder.iterdir():
            if entry.name == ".git" or entry.resolve() == Path(self.site.database).resolve():
                continue
            if not (entry.name in _READ_ONLY and subprocess.run(["cp", "-rl", str(entry), str(self.data)], capture_output=True).returncode == 0):
                subprocess.run(["cp", "-r", str(entry), str(self.data)], check=True)
        for left in ("", "-wal", "-shm", "-journal"):           # never the real data in a copy
            (self.data / (self.site.inside + left)).unlink(missing_ok=True)

    def _ready(self, seconds: float = 90) -> None:
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise RuntimeError(f"the application stopped at once: {self.log.read_text('utf-8', 'replace')[-800:]}")
            with contextlib.suppress(httpx.HTTPError):
                code = httpx.get(self.url + "/", timeout=5, trust_env=False).status_code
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
        subprocess.run(["rm", "-rf", str(self.home)], capture_output=True)      # ten times as fast as shutil when several copies stop at once
        shutil.rmtree(self.home, ignore_errors=True)
