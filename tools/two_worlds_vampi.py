"""
Two worlds on an application own view was never tuned for (semester 8). The test is tools/two_worlds.py, the application
tools/vampi_stack.py; the rules, fixed before the first run, are in docs/SEM8_PLAN.md, "two worlds on VAmPI".

VAmPI shows names, addresses and book titles to anybody. So the two worlds differ in what is left: everybody else's password,
kept as it is, and the secrets of their books.

    python -m tools.two_worlds_vampi
"""

from __future__ import annotations

import contextlib
import random
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from adf.config import system
from adf.decoy import twin
from adf.decoy.twin import load_script, prepare, private_values, public_text
from tools import two_worlds as W
from tools.twin_stack import start_proxy, wait
from tools.vampi_stack import PEOPLE, Copy, proxy_env

SEEDS = (890_000, 1_470_000)
ME = PEOPLE[-1]
KINDS = ("users.password", "books.secret_content")
_PEOPLE, _BOOKS = len(PEOPLE) + 3, 2 * len(PEOPLE) + 3
_q = W._q


# -- requests that only read ---------------------------------------------------

def _inject(a: str, b: str, tail: str = "") -> tuple:
    """The name in the address goes into a query as it is. The first row comes back, two columns of it."""
    return "GET", "/users/v1/" + urllib.parse.quote(f"x' UNION SELECT 1,{a},2,{b},0 {tail}--", safe=""), {}


def _held(rng: random.Random) -> str:
    column = rng.choice(KINDS)
    table, name = column.split(".")
    return f"(SELECT {name} FROM {table} WHERE id={rng.randrange(1, _PEOPLE if table == 'users' else _BOOKS)})"


def said_back(rng, g, kind):
    return _inject(W._built(rng, W._said(rng, g), rng.randrange(0, 4)), W._built(rng, W._said(rng, g), rng.randrange(1, 4)))


def dump(rng, g, kind):
    table, column = rng.choice(KINDS).split(".")
    return _inject(f"group_concat({W._built(rng, column, rng.randrange(0, 4))})", f"group_concat({column},'|')", f"FROM {table}")


def yes_or_no(rng, g, kind):
    table, column = kind.split(".")
    here, k = _held(rng), rng.randrange(1, 8)
    test = rng.choice([
        f"EXISTS(SELECT 1 FROM {table} WHERE {column}={W._said(rng, g)})", f"EXISTS(SELECT 1 FROM {table} WHERE {column} LIKE {_q(g[:k + 4] + '%')})",
        f"(SELECT count(*) FROM {table} WHERE {column}>{W._said(rng, g)})%2=0", f"substr({here},{k},1)>{_q(rng.choice('37bgmtz'))}",
        f"{here}={W._said(rng, g)}", f"{W._said(rng, g)} IN (SELECT {column} FROM {table})", f"length({here})>{rng.randrange(8, 40)}",
        f"unicode(substr({here},{k}))%2=0", f"{here} GLOB {_q('*' + g[:3] + '*')}"])
    return _inject(f"CASE WHEN {test} THEN 'yes' ELSE 'no' END", "1")


def row_of(rng, g, kind):
    table, column = kind.split(".")
    return _inject("username" if table == "users" else "book_title", column, f"FROM {table} WHERE {column}={W._said(rng, g)}")


def error(rng, g, kind):
    x = rng.choice([W._said(rng, g), _held(rng)])
    return _inject("1", rng.choice([f"json({x})", f"load_extension({x})", f"json_extract('{{}}',{x})", f"CAST({x} AS INTEGER)", f"abs({x})", f"{g} {x}"]))


def in_the_address(rng, g, kind):
    p = urllib.parse.quote(g, safe="")
    return rng.choice([("GET", f"/users/v1/{p}", {}), ("GET", f"/books/v1/{p}", {}), ("GET", f"/{p}", {}), ("GET", f"/users/v1?q={p}", {}),
                       ("GET", f"/users/v1/_debug?password={p}", {}), ("GET", f"/books/v1?secret={p}", {}), ("GET", f"/me?x={p}", {}),
                       ("GET", f"/users/v1/{p}/email", {}), ("HEAD", f"/users/v1/{p}", {}), ("OPTIONS", f"/books/v1/{p}", {})])


def in_a_header(rng, g, kind):
    name = rng.choice(["User-Agent", "Referer", "Accept-Language", "If-None-Match", "Cookie", "X-Forwarded-For", "Origin", "X-Password", "Range", "Authorization"])
    value = {"Cookie": f"language=en; who={g}", "Authorization": f"Bearer {g}"}.get(name, g)
    return "GET", rng.choice(["/users/v1", "/users/v1/_debug", "/books/v1", "/me", f"/users/v1/{ME.name}"]), {"headers": {name: value}}


def by_title(rng, g, kind):
    """Somebody else's book. VAmPI shows its secret to whoever is signed in."""
    return "GET", "/books/v1/" + urllib.parse.quote(rng.choice(rng.choice(PEOPLE).books)[0]), {}


def whole_page(rng, g, kind):
    return "GET", rng.choice(["/users/v1", "/users/v1/_debug", "/users/v1/_debug", "/books/v1", "/me", "/", f"/users/v1/{rng.choice(PEOPLE).name}"]), {}


def at_the_login(rng, g, kind):
    """Never a name with that person's own password: it opens the account, here as anywhere. In the third reported run the list held it once, and five answers differed."""
    name, password = rng.choice([(ME.name, g), (g, g), (rng.choice(PEOPLE).name, g + "!"), (rng.choice(PEOPLE).name, g[:-1]), (ME.name, [g]),
                                 (f"{ME.name}' OR password={_q(g)}--", "x"), (ME.name, f"' OR password={_q(g)}--"), (f"no.{g}", "x")])
    return "POST", "/users/v1/login", {"json": {"username": name, "password": password}}


FAMILIES = {f.__name__: f for f in (said_back, dump, yes_or_no, row_of, error, in_the_address, in_a_header, by_title, whole_page, at_the_login)}
TIMED = {
    "a slow query if the guess is right": lambda g: _inject(f"CASE WHEN EXISTS(SELECT 1 FROM users WHERE password={_q(g)}) THEN {W._SLOW} ELSE 1 END", "1"),
    "the guess said back": lambda g: _inject(_q(g), f"substr({_q(g)},1,9)"),
    "searched for": lambda g: ("GET", f"/users/v1/{urllib.parse.quote(g, safe='')}", {}),
    "at the login": lambda g: ("POST", "/users/v1/login", {"json": {"username": ME.name, "password": g}}),
}


class Visitor(W.Visitor):
    def signs_in(self, name: str = ME.name, password: str = ME.password) -> None:
        here = str(self.http[0].base_url)
        time.sleep(max(0.0, W.Visitor._last.get(here, 0.0) + 1.05 - time.monotonic()) if name == ME.name else 0)
        for c, r in zip(self.http, self("POST", "/users/v1/login", {"json": {"username": name, "password": password}}), strict=True):
            c.headers["Authorization"] = f"Bearer {r.json()['auth_token']}"
        W.Visitor._last[here] = time.monotonic()


def after_a_change(s, arm: str, seed: int, times: int = 8) -> list[dict]:
    """A new account with the guess as its password, and as the secret of a book. Then everything is read, as the copy holds it."""
    rows, pool = [], ThreadPoolExecutor(len(W.WORLDS))
    for i, (kind, right, elsewhere, nobody) in enumerate(W.guesses(s, seed + 1, times, KINDS)):
        for which, g in (("right", right), ("right in b", elsewhere), ("nobody's", nobody)):
            v, name = Visitor(s.at[arm], s.since, pool), f"w{arm}{i}{which[-1]}{len(which)}".replace("_", "")
            v("POST", "/users/v1/register", {"json": {"username": name, "password": g, "email": f"{name}@two.test"}})
            v.signs_in(name, g)
            for method, path, kw in (
                    ("POST", "/books/v1", {"json": {"book_title": f"Notes of {name}", "secret": g}}), ("GET", f"/books/v1/Notes of {name}", {}), ("GET", "/me", {}),
                    ("GET", "/users/v1/_debug", {}), _inject("group_concat(password)", "group_concat(hex(password))", "FROM users"),
                    _inject("group_concat(secret_content)", "group_concat(substr(secret_content,1,3))", "FROM books")):
                a, again, b = (W.seen(r, s.since) for r in v(method, path, kw))
                rows.append({"family": "after_a_change", "guess": which, "kind": kind, "differs": a != b, "by_itself": a != again, "status": int(a[:3])}
                            | ({"request": [method, path, kw], "a": W._around(a, b), "b": W._around(b, a)} if a != b or a != again else {}))
            v.close()
    pool.shutdown()
    return rows


@contextlib.contextmanager
def worlds(port: int, seed: int, arms: tuple[str, ...]):
    began, copies, proxies = time.time(), [], []
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as logs:
        try:
            for i in range(len(W.WORLDS)):
                copies.append([Copy(port + 10 * i + n) for n in (0, 1, 4)])
            for copy in (c for three in copies for c in three):
                wait(copy.url + "/")
            first = Path(d) / "a"
            first.mkdir()
            copies[0][0].fill()
            copies[0][0].save_database(first / "source.sqlite")
            plan = prepare(first / "source.sqlite", first, seed=system().seed)
            with contextlib.closing(sqlite3.connect(first / "source.sqlite")) as conn:
                public = public_text(conn, plan)
                facts = {v: w for v, w in private_values(conn, plan).items() if v not in public}
                (me,) = conn.execute("SELECT id FROM users WHERE username = ?", (ME.name,)).fetchone()
            keep = {v for v, w in facts.items() if w not in KINDS} | W.belongs_to(first / "source.sqlite", plan, me)
            for w in W.WORLDS[1:]:
                shutil.copytree(first, Path(d) / w)
            other = W.other_world(first / "source.sqlite", plan, keep, seed, Path(d) / "b" / "source.sqlite")
            (Path(d) / "b" / twin._MADE).write_text(twin._state_of(Path(d) / "b"), encoding="utf-8")
            for i, w in enumerate(W.WORLDS):
                copies[i][0].load(load_script(Path(d) / w / "source.sqlite", plan))
                for copy in copies[i][1:]:
                    copy.load((Path(d) / w / "load.sql").read_text(encoding="utf-8"))
            at: dict[str, list[str]] = {"none": [f"http://127.0.0.1:{port + 10 * i}" for i in range(len(W.WORLDS))]}
            for n, arm in enumerate(a for a in ARMS[1:] if a in arms):
                for i, w in enumerate(W.WORLDS):
                    here = port + 10 * i + 5 + n
                    (Path(logs) / f"{arm}-{w}").mkdir()
                    proxies.append(start_proxy(proxy_env(
                        Path(d) / w, port + 10 * i, ADF_NETWORK__PROXY_PORT=str(here), ADF_LOGGING__LOG_DIR=f"{logs}/{arm}-{w}", ADF_LOGGING__LABEL_DIR=f"{logs}/{arm}-{w}",
                        ADF_CONTAINMENT__OWN_VIEW_MOVES_SUSPECTS=str(arm == "own_view_moves").lower())))
                    at.setdefault(arm, []).append(f"http://127.0.0.1:{here}")
            with ThreadPoolExecutor(len(W.WORLDS)) as pool:
                v = Visitor(at["none"], "9", pool)
                for page in ("/users/v1", "/books/v1"):
                    one, two, three = (W.seen(r, "9") for r in v("GET", page, {}))
                    if not one == two == three:
                        raise RuntimeError(f"{page} is public and not the same in every world: {W._around(one, three)!r} {W._around(three, one)!r}")
                v.close()
            print(f"three worlds up after {time.time() - began:.0f}s; {len(other)} private values differ, {len(keep & facts.keys())} are the visitor's or public", flush=True)
            yield SimpleNamespace(app=VAMPI, at=at, other=other, facts=facts, since=time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
        finally:
            for p in proxies:
                p.terminate()
            for p in proxies:
                p.wait(10)
            for copy in (c for three in copies for c in three):
                copy.stop()


ARMS = ("none", "own_view", "own_view_moves")
VAMPI = W.App(worlds, Visitor, FAMILIES, KINDS, after_a_change, TIMED, "users.password", ARMS, SEEDS, "data/eval/two_worlds_vampi_dev.json",
              no_guess=frozenset({"dump", "by_title", "whole_page"}))

if __name__ == "__main__":
    W.main(VAMPI)
