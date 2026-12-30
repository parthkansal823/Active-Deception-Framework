"""
A real application, to see what own view does outside of applications made for practice (semester 8).

memos (https://github.com/usememos/memos, MIT licence) keeps people's notes. It is what a website of today looks like: a page in
React that talks to an API in JSON, a server in Go, passwords in bcrypt, a session in a signed cookie, an API key for other programs.
Nobody made it vulnerable on purpose. Version 0.9.0 (December 2022) lets anybody read everybody's private notes:

    GET /api/memo/all?visibility=PRIVATE

It is not part of this repository. Take the program out of the image its makers published, once:

    docker create --name m neosmemo/memos:0.9.0 && docker cp m:/usr/local/memos/memos . && docker rm m

then set MEMOS_BIN to that file (it needs the package `musl`, except on Alpine). Localhost only.
"""

from __future__ import annotations

import contextlib
import json
import os
import random
import re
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

#: All that is said about memos, from its routes and its tables (docs/SEM8_PLAN.md, "a real application").
DIALECT = {"ADF_APPLICATION__NAMES_WITH_APOSTROPHE": "true", "ADF_APPLICATION__WITHIN_FITTED": "true", "ADF_APPLICATION__LOGIN_PATH": "/api/auth/signin", "ADF_APPLICATION__USERNAME_FIELD": "username",
           "ADF_APPLICATION__OBJECT_PATH": r"^/api/(memo|resource|user)/\d+"}
#: As corrected after the first run, which had a list of numbered pages instead of the rows, and no word about the key.
OWN_VIEW = {
    "ADF_DECOY__PUBLIC_PAGES": "=/api/memo/all, =/api/memo, =/api/memo/{id}, =/u/{id}/rss.xml, =/api/user/{id}, =/api/user, =/api/status",
    # who wrote a note may be seen. Not the address, which this version shows too
    "ADF_DECOY__SHARED_ROWS": "memo[visibility=PUBLIC], memo[visibility=PROTECTED]:members, user.username, user.nickname",
    "ADF_DECOY__NAME_PAGES": "/api/auth/signin, /api/auth/signup",      # both say whether there is such a name
    "ADF_DECOY__DRAWN_FIELDS": "openId",                                # the API key, which each copy draws for itself
    "ADF_DECOY__KEY_FIELDS": "openId",
}
#: What a person must correct in the plan, or no copy can be made: the table allows three roles.
OVERRIDES = {"user.role": "keep"}

_FIRST = ["anjali", "bhavesh", "chitra", "deepak", "esther", "farhan", "gauri", "harpreet", "ishaan", "jyoti", "kabir", "lavanya",
          "manish", "nandini", "omkar", "pallavi", "qadir", "ritika", "sandeep", "tanvi", "umesh", "vidya", "wasim", "yamini"]
_SURNAMES = ["Bhatt", "Chawla", "Dutta", "Fernandes", "Ghosh", "Iyer", "Joshi", "Kulkarni", "Menon", "Nair", "Pillai", "Rao"]
_THINGS = ["lighthouse", "monsoon", "ferry", "tamarind", "clock", "banyan", "postcard", "railway", "kite", "mango", "river", "attic"]
_PLACES = ["Nashik", "Kochi", "Ranchi", "Mysuru", "Shimla", "Jodhpur", "Imphal", "Guntur"]


class Person:
    def __init__(self, n: int) -> None:
        rng = random.Random(f"memos:{n}")
        code, thing = lambda: rng.randint(10_000, 99_999), lambda: rng.choice(_THINGS)
        self.name = f"{_FIRST[n]}{rng.randint(10, 99)}"
        self.nickname = f"{_FIRST[n].title()} {rng.choice(_SURNAMES)}"
        self.email = f"{_FIRST[n]}.{thing()}{rng.randint(10, 99)}@postbox.test"
        self.password = f"{thing().title()}-{rng.randint(1000, 9999)}"
        self.notes = [("PRIVATE", f"#money the locker at {rng.choice(_PLACES)} opens with {code()}, not with the old {thing()} key"),
                      ("PRIVATE", f"#health call Dr {rng.choice(_SURNAMES)} about report {code()} before Monday"),
                      ("PROTECTED", f"#team the {thing()} room is booked, door code {code()}"),
                      ("PUBLIC", f"#reading finished the book about the {thing()} and the {thing()}, page {code()}")]
        self.file = (f"{thing()}-{code()}.txt", f"policy number {code()}-{code()} of {self.nickname}")
        self.shortcut = (f"{thing().title()} {code()}", json.dumps([{"type": "TAG", "value": {"operator": "CONTAIN", "value": f"{thing()}{code()}"}}]))


#: The first one runs the site.
PEOPLE = [Person(n) for n in range(len(_FIRST))]


class Browser:
    """Keeps cookies by itself: memos marks its own as only for https, and a server for https stands in front of it elsewhere."""

    def __init__(self, base: str) -> None:
        self.http, self.cookies = httpx.Client(base_url=base, timeout=20, trust_env=False), {}

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        self.http.cookies.clear()
        cookie = {"Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())} if self.cookies else {}
        r = self.http.request(method, path, headers=cookie | kw.pop("headers", {}), **kw)
        for line in r.headers.get_list("set-cookie"):
            name, value = re.match(r"([^=]+)=([^;]*)", line).groups()
            self.cookies[name] = value
        return r

    def signs_in(self, person) -> httpx.Response:
        return self("POST", "/api/auth/signin", json={"username": person.name, "password": person.password})

    def close(self) -> None:
        self.http.close()


class Copy:
    """One unmodified memos with a folder of its own."""

    def __init__(self, port: int) -> None:
        self.url = f"http://127.0.0.1:{port}"
        self.home = Path(tempfile.mkdtemp(prefix="adf-memos-"))
        self.database = self.home / "memos_prod.db"
        with (self.home / "out.log").open("w") as out:
            self.process = subprocess.Popen([str(Path(os.environ["MEMOS_BIN"]).absolute()), "--mode", "prod", "--port", str(port), "--data", str(self.home)],
                                            cwd=self.home, env={"PATH": os.environ.get("PATH", ""), "HOME": str(self.home)}, stdout=out, stderr=subprocess.STDOUT)

    def fill(self) -> None:
        """Through its own API, as people would."""
        for n, p in enumerate(PEOPLE):
            b = Browser(self.url)

            def ask(method: str, path: str, b=b, **kw):
                return b(method, path, **kw).raise_for_status().json()["data"]
            me = ask("POST", "/api/auth/signup", json={"username": p.name, "password": p.password, "role": "USER" if n else "HOST"})["id"]
            if not n:
                ask("POST", "/api/system/setting", json={"name": "allowSignUp", "value": "true"})
            ask("PATCH", f"/api/user/{me}", json={"nickname": p.nickname, "email": p.email})
            file = ask("POST", "/api/resource", files={"file": (p.file[0], p.file[1].encode(), "text/plain")})["id"]
            for k, (visibility, content) in enumerate(p.notes):
                ask("POST", "/api/memo", json={"content": content, "visibility": visibility, "resourceIdList": [] if k else [file]})
            ask("POST", "/api/shortcut", json={"title": p.shortcut[0], "payload": p.shortcut[1]})
            for tag in ("money", "health"):
                b("POST", "/api/tag", json={"name": tag}).raise_for_status()         # not in 0.8.3, which answers with its page
            b.close()

    def spread(self) -> None:
        """As if all this had been written in the last 300 days, not in two seconds: the site shows it in this order, with its dates."""
        with contextlib.closing(sqlite3.connect(self.database, timeout=10)) as conn:
            for table in ("user", "memo", "resource", "shortcut"):
                n = conn.execute(f"SELECT max(id) FROM {table}").fetchone()[0]
                conn.execute(f"UPDATE {table} SET created_ts = created_ts - 86400 - (? - id) * (300 * 86400 / ?), "
                             f"updated_ts = created_ts - 86400 - (? - id) * (300 * 86400 / ?)", (n, n, n, n))
            conn.commit()

    def save_database(self, to: Path) -> None:
        with contextlib.closing(sqlite3.connect(self.database)) as a, contextlib.closing(sqlite3.connect(to)) as b:
            a.backup(b)

    def load(self, sql: str) -> None:
        with contextlib.closing(sqlite3.connect(self.database, timeout=10)) as conn:
            conn.executescript(sql)

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        shutil.rmtree(self.home, ignore_errors=True)


@contextlib.contextmanager
def copies(folder: Path, port: int, overrides: dict[str, str] | None = None):
    """The application on `port`, the decoy on the next, an untouched copy on the third, and on the fifth
    the twin everybody reads from. Yields ((real, decoy, untouched, view), plan)."""
    started: list[Copy] = []
    try:
        for p in (port, port + 1, port + 2, port + 4, port + 5):
            started.append(Copy(p))
        for c in started:
            wait(c.url + "/api/ping")
        time.sleep(0.3)
        if any(c.process.poll() is not None for c in started):      # then something older answered on that port
            raise RuntimeError(f"a copy of memos stopped at once; is one of the ports from {port} on in use?")
        *_, first = started             # it remembers the people it has seen, so the copies in use start from the finished database
        first.fill()
        first.spread()
        first.save_database(folder / "source.sqlite")
        started.pop().stop()
        real, decoy, untouched, view = started
        plan = prepare(folder / "source.sqlite", folder, seed=system().seed, overrides=learnt_settings.overrides(OVERRIDES if overrides is None else overrides))
        left = surviving_values(folder / "source.sqlite", folder / "twin.sqlite", plan)
        if left:
            raise RuntimeError(f"real private values survive in the twin: {left}")
        for c in (decoy, view):
            c.load((folder / "load.sql").read_text(encoding="utf-8"))
        for c in (real, untouched):
            c.load(load_script(folder / "source.sqlite", Plan.load(folder / "plan.json")))
        yield tuple(started), plan
    finally:
        for c in started:
            c.stop()


def proxy_env(folder: Path, port: int, **extra: str) -> dict:
    return dict(os.environ, **{
        **ALL_ON, **DIALECT, **OWN_VIEW, "ADF_MODE": "b4_full", "ADF_DECOY__LIVE_SQL": "false", "ADF_BAIT__ENABLED": "false",
        "ADF_CONTAINMENT__OWN_VIEW": "true", "ADF_DECOY__TWIN_DIR": str(folder), "ADF_SESSION__APP_COOKIE_NAME": "memos_session",
        "ADF_NETWORK__PROXY_PORT": str(port + 3), "ADF_NETWORK__TARGET_UPSTREAM": f"http://127.0.0.1:{port}",
        "ADF_NETWORK__DECOY_UPSTREAM": f"http://127.0.0.1:{port + 1}", "ADF_DECOY__VIEW_UPSTREAM": f"http://127.0.0.1:{port + 4}",
        "NO_PROXY": "*", "no_proxy": "*", **extra})
