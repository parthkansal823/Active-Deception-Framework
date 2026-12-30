"""
A third application, to see what own view does where nobody tuned it (semester 8).

VAmPI (https://github.com/erev0s/VAmPI, MIT licence) is a small API for books and their owners, vulnerable
on purpose. Somebody else wrote it, and it differs from Juice Shop where that hurts: passwords are stored as
they are, a person is addressed by name and not by number, and a failed login is answered with 200.

It is not part of this repository. Once:

    git clone https://github.com/erev0s/VAmPI && git -C VAmPI checkout 9d79f9d
    python3.11 -m venv vampi-env && vampi-env/bin/pip install -r VAmPI/requirements.txt

then set VAMPI_DIR to the first folder and VAMPI_PYTHON to vampi-env/bin/python. Localhost only.
"""

from __future__ import annotations

import contextlib
import os
import random
import shutil
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

import httpx

from adf.config import system
from adf.decoy.twin import Plan, load_script, prepare, surviving_values
from adf.proxy.containment import ALL_ON
from tools import learnt_settings
from tools.twin_stack import wait

DATABASE = "database/database.db"
#: All that is said about VAmPI, from its README and its API description (docs/SEM8_PLAN.md, "a third application").
#: Added after the first run: the pages with {name} and the login as a name page.
DIALECT = {"ADF_APPLICATION__NAMES_WITH_APOSTROPHE": "true", "ADF_APPLICATION__WITHIN_FITTED": "true", "ADF_APPLICATION__LOGIN_PATH": "/users/v1/login", "ADF_APPLICATION__USERNAME_FIELD": "username",
           "ADF_APPLICATION__OBJECT_PATH": r"^/books/v1/[^/]+"}
OWN_VIEW = {
    # "an unregistered user can see minimal information"
    "ADF_DECOY__PUBLIC_PAGES": "/users/v1, /books/v1, /users/v1/{name}, /users/v1/{name}/email, /users/v1/{name}/password",
    "ADF_DECOY__CHANGING_GETS": "/createdb",
    "ADF_DECOY__NAME_PAGES": "/users/v1/register, /users/v1/login",         # both say whether there is such a name
}

_FIRST = ["anjali", "bhavesh", "chitra", "deepak", "esther", "farhan", "gauri", "harpreet", "ishaan", "jyoti", "kabir", "lavanya",
          "manish", "nandini", "omkar", "pallavi", "qadir", "ritika", "sandeep", "tanvi", "umesh", "vidya", "wasim", "yamini",
          "zubin", "aparna", "balaji", "charu", "dhruv", "ekta", "feroz", "geeta", "hemant", "indira", "jatin", "kavya"]
_THINGS = ["Lighthouse", "Monsoon", "Ferryman", "Tamarind", "Clockmaker", "Banyan", "Postcard", "Railway", "Kite", "Mango", "River", "Attic"]


class Person:
    def __init__(self, n: int) -> None:
        rng = random.Random(f"vampi:{n}")
        self.name = f"{_FIRST[n]}{rng.randint(10, 99)}"
        self.email = f"{_FIRST[n]}.{rng.choice(_THINGS).lower()}@postbox.test"
        self.password = f"{rng.choice(_THINGS)}-{rng.randint(1000, 9999)}"
        self.books = [(f"The {rng.choice(_THINGS)} of {_FIRST[n].title()} {k}", f"kept behind the {rng.choice(_THINGS).lower()} {rng.randint(10_000, 99_999)}")
                      for k in (1, 2)]


#: Who already has an account when the visitors come. VAmPI's own three (name1, name2, admin) are there too.
PEOPLE = [Person(n) for n in range(len(_FIRST))]


class Copy:
    """One unmodified VAmPI with a folder of its own."""

    def __init__(self, port: int) -> None:
        self.url = f"http://127.0.0.1:{port}"
        self.home = Path(tempfile.mkdtemp(prefix="adf-vampi-"))
        shutil.copytree(os.environ["VAMPI_DIR"], self.home / "app", ignore=shutil.ignore_patterns(".git", "*.db"))
        # its own start (`python app.py`) listens on every network and restarts itself when a file changes
        start = f"from config import vuln_app; vuln_app.run(host='127.0.0.1', port={port}, debug=False)"
        with (self.home / "out.log").open("w") as out:
            self.process = subprocess.Popen([str(Path(os.environ["VAMPI_PYTHON"]).absolute()), "-c", start], cwd=self.home / "app",
                                            env={"PATH": os.environ.get("PATH", ""), "HOME": str(self.home)},
                                            stdout=out, stderr=subprocess.STDOUT)

    def _tables(self) -> None:
        """It names its first three books at random and fails when two get the same name, so more than once."""
        for _ in range(20):
            if httpx.get(self.url + "/createdb", trust_env=False).status_code == 200:
                return
        raise RuntimeError("VAmPI could not make its database")

    def fill(self) -> None:
        """Through its own API, as people would."""
        self._tables()
        with httpx.Client(base_url=self.url, trust_env=False) as http:
            for p in PEOPLE:
                http.post("/users/v1/register", json={"username": p.name, "password": p.password, "email": p.email}).raise_for_status()
                token = http.post("/users/v1/login", json={"username": p.name, "password": p.password}).json()["auth_token"]
                for title, secret in p.books:
                    http.post("/books/v1", json={"book_title": title, "secret": secret},
                              headers={"Authorization": f"Bearer {token}"}).raise_for_status()

    def save_database(self, to: Path) -> None:
        shutil.copyfile(self.home / "app" / DATABASE, to)

    def load(self, sql: str) -> None:
        self._tables()
        conn = sqlite3.connect(self.home / "app" / DATABASE)
        conn.executescript(sql)
        conn.close()

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        shutil.rmtree(self.home, ignore_errors=True)


@contextlib.contextmanager
def copies(folder: Path, port: int):
    """The application on `port`, the decoy on the next, an untouched copy on the third, and on the fifth
    the twin everybody reads from. Yields ((real, decoy, untouched, view), plan)."""
    started: list[Copy] = []
    try:
        for p in (port, port + 1, port + 2, port + 4):
            started.append(Copy(p))
        for c in started:
            wait(c.url + "/")
        time.sleep(0.5)
        if any(c.process.poll() is not None for c in started):      # then something older answered on that port
            raise RuntimeError(f"a copy of VAmPI stopped at once; is one of the ports from {port} on in use?")
        real, decoy, untouched, view = started
        real.fill()
        real.save_database(folder / "source.sqlite")
        plan = prepare(folder / "source.sqlite", folder, seed=system().seed, overrides=learnt_settings.overrides({}))
        left = surviving_values(folder / "source.sqlite", folder / "twin.sqlite", plan)
        if left:
            raise RuntimeError(f"real private values survive in the twin: {left}")
        for c in (decoy, view):
            c.load((folder / "load.sql").read_text(encoding="utf-8"))
        untouched.load(load_script(folder / "source.sqlite", Plan.load(folder / "plan.json")))
        yield tuple(started), plan
    finally:
        for c in started:
            c.stop()


def proxy_env(folder: Path, port: int, **extra: str) -> dict:
    return dict(os.environ, **{
        **ALL_ON, **DIALECT, **OWN_VIEW, "ADF_MODE": "b4_full", "ADF_DECOY__LIVE_SQL": "false", "ADF_BAIT__ENABLED": "false",
        "ADF_CONTAINMENT__OWN_VIEW": "true", "ADF_DECOY__TWIN_DIR": str(folder), "ADF_SESSION__APP_COOKIE_NAME": "token",
        "ADF_NETWORK__PROXY_PORT": str(port + 3), "ADF_NETWORK__TARGET_UPSTREAM": f"http://127.0.0.1:{port}",
        "ADF_NETWORK__DECOY_UPSTREAM": f"http://127.0.0.1:{port + 1}", "ADF_DECOY__VIEW_UPSTREAM": f"http://127.0.0.1:{port + 4}",
        "NO_PROXY": "*", "no_proxy": "*", **extra})
