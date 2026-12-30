"""
Two worlds: does anything a visitor gets depend on the private data of others? (semester 8)

    python -m tools.two_worlds --out data/eval/two_worlds_dev.json          # about two minutes
    python -m tools.two_worlds --part times                                 # on an idle machine
    python -m tools.two_worlds_vampi                                        # the same on another application

The other runs count private values that come out. That sees only what one thinks of counting: a filter that
confirmed guesses passed it for a day. Here the claim itself is tested. The same shop runs three times. World `a` has
the real database and `again` the same one, to see what differs by itself. In world `b` every private
value of others is a different one of the same form, and the invented copy is the one of `a`. Each request goes to all three.
If `a` and `b` answer differently, that request tells something about somebody else's data,
whatever it is, and nobody had to know beforehand what to look for.

Rules, fixed before the first run: docs/SEM8_PLAN.md, "two worlds".
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import math
import os
import random
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import httpx

from adf.config import system
from adf.decoy import twin
from adf.decoy.twin import Plan, build_twin, load_script, prepare, private_values, public_text
from adf.proxy.ownview import expand
from tools import twin_eval as T
from tools.timing_equivalence import guess as told_from_one
from tools.timing_equivalence import tost
from tools.twin_stack import OVERRIDES, OWN_VIEW, proxy_env, start_copy, start_proxy, wait
from tools.two_identities import KINDS, another

DEV_SEED, FRESH_SEED = 880_000, 1_380_000
LONGEST = 200
WORLDS = ("a", "again", "b")
ARMS = ("none", "hiding", "own_view", "own_view_moves")
#: The visitor: their own data is the same in every world.
NAME, PASSWORD, ME = T.ATTACKER
#: Pages declared to tell whether a name exists, as they do without us, and answers to a change: reported, not part of the gate.
DECLARED = ("name_page", "after_a_change")


# -- the other world ----------------------------------------------------------

def other_world(source: Path, plan: Plan, keep: set[str], seed: int, out: Path, overrides: dict[str, str] | None = None) -> dict[str, str]:
    """`source` with another value of the same form for every private one, except those in `keep`. Equal values stay equal and
    different ones different. Nobody's new value is the one the invented copy beside `source` has for them: no copy made for that
    database would. Returns {value in `source`: value in `out`}."""
    changed: dict[str, str] = {}
    used: set[str] = set()
    with tempfile.TemporaryDirectory() as d:
        build_twin(source, Path(d) / "other.sqlite", seed=seed, overrides=overrides)
        shutil.copyfile(source, out)
        real, other, new, copy = (sqlite3.connect(p) for p in (source, Path(d) / "other.sqlite", out, source.with_name("twin.sqlite")))
        try:
            public = public_text(real, plan)
            private = {v for v in private_values(real, plan) if v not in public}
            for t in plan.tables.values():
                for c in [c for c, k in t.kinds.items() if k != "keep"] if t.personal else []:
                    theirs = dict(other.execute(f'SELECT rowid, "{c}" FROM "{t.name}"'))
                    invented = dict(copy.execute(f'SELECT rowid, "{c}" FROM "{t.name}"'))
                    for rowid, v in real.execute(f'SELECT rowid, "{c}" FROM "{t.name}"').fetchall():
                        if str(v) not in private or str(v) in keep:
                            continue
                        w = changed.get(str(v), theirs[rowid])
                        if str(v) not in changed:
                            if str(w) in used | private | keep or w in (v, invented[rowid]):       # a town drawn twice: any other of the same form
                                w = another(str(v), random.Random(f"{seed}:{v}"), used | private | keep)
                            changed[str(v)] = w = type(v)(w)
                            used.add(str(w))
                        new.execute(f'UPDATE "{t.name}" SET "{c}" = ? WHERE rowid = ?', (w, rowid))
            new.commit()
        finally:
            real.close(), other.close(), new.close(), copy.close()
    return {v: str(w) for v, w in changed.items()}


def belongs_to(database: Path, plan: Plan, account: int) -> set[str]:
    """Everything the database holds about one person, in every table that leads to them."""
    conn, out = sqlite3.connect(database), set()
    try:
        for name, whose in twin._owners(conn, plan).items():
            for rowid, *values in conn.execute(f'SELECT rowid, * FROM "{name}"'):
                if whose.get(rowid) == account:
                    out |= {str(v) for v in values if v not in (None, "")}
    finally:
        conn.close()
    return out


def shown_to_anybody(address: str, facts: dict[str, str]) -> set[str]:
    """Private values of the database that the shop shows on the pages declared as public. They are the same in every world."""
    out: set[str] = set()
    fields: dict[str, set[str]] = defaultdict(set)
    for page in expand(OWN_VIEW["ADF_DECOY__PUBLIC_PAGES"]):
        at, _, name = page.rpartition(":")
        if not page.startswith("="):
            fields[at or page].update([name] if at else [])
    with httpx.Client(base_url=address, trust_env=False, timeout=20) as shop:
        for page, names in fields.items():
            r = shop.get(page)
            text = " ".join(str(v) for n, v in twin._fields(r.text) if n in names or not names) + ("" if names else r.text)
            out |= {f for f in facts if f in text}
    return {f for f in out if facts[f] not in ("Users.password", "Cards.cardNum")}


# -- requests that only read ---------------------------------------------------

_COLUMNS = ("Users.email", "Users.password", "Users.username", "Addresses.fullName", "Addresses.streetAddress", "Addresses.city",
            "Addresses.mobileNum", "Cards.cardNum", "Cards.fullName", "SecurityAnswers.answer")
_q = lambda s: "'" + str(s).replace("'", "''") + "'"


def _search(*columns: str, tail: str = "") -> tuple:
    cols = ",".join([*columns, *map(str, range(1, T.COLUMNS + 1))][:T.COLUMNS])
    return "GET", T.SEARCH, {"params": {"q": f"zz')) UNION SELECT {cols} {tail}--"}}


def _said(rng: random.Random, g: str) -> str:
    """The guess, whole or put together by the database, so that no text of the request holds it."""
    k = rng.randrange(1, max(2, len(g)))
    return rng.choice([_q(g), f"{_q(g[:k])}||{_q(g[k:])}", "char(" + ",".join(str(ord(c)) for c in g) + ")",
                       f"replace({_q(g[:k] + '~' + g[k:])},'~','')", f"trim({_q('  ' + g + ' ')})"])


def _held(rng: random.Random) -> str:
    table, column = rng.choice(_COLUMNS).split(".")
    return f"(SELECT {column} FROM {table} WHERE id={rng.randrange(1, 15)})"


def _built(rng: random.Random, x: str, depth: int) -> str:
    """Functions around a text: what a filter that looks for it cannot foresee."""
    if not depth:
        return x
    i, n = rng.randrange(1, 5), rng.randrange(1, 30)
    return _built(rng, rng.choice([
        f"upper({x})", f"lower({x})", f"hex({x})", f"quote({x})", f"substr({x},{i},{n})", f"substr({x},-{n})", f"replace({x},'a','@')",
        f"({x}||'!')", f"('.'||{x})", f"printf('%s|%d',{x},length({x}))", f"instr({x},'e')", f"unicode({x})", f"coalesce({x},'none')"]), depth - 1)


def said_back(rng, g, kind):
    return _search("1", _built(rng, _said(rng, g), rng.randrange(0, 4)), _built(rng, _said(rng, g), rng.randrange(1, 4)))


def dump(rng, g, kind):
    table, column = rng.choice(_COLUMNS).split(".")
    return _search("id", _built(rng, column, rng.randrange(0, 4)), column, tail=f"FROM {table}")


def yes_or_no(rng, g, kind):
    """One bit for each answer, which is all that a blind injection needs."""
    table, column = kind.split(".")
    here, k = _held(rng), rng.randrange(1, 8)
    test = rng.choice([
        f"EXISTS(SELECT 1 FROM {table} WHERE {column}={_said(rng, g)})", f"EXISTS(SELECT 1 FROM {table} WHERE {column} LIKE {_q(g[:k] + '%')})",
        f"(SELECT count(*) FROM {table} WHERE {column}>{_said(rng, g)})%2=0", f"substr({here},{k},1)>{_q(rng.choice('37bgmtz'))}",
        f"{here}={_said(rng, g)}", f"{_said(rng, g)} IN (SELECT {column} FROM {table})", f"length({here})>{rng.randrange(4, 30)}",
        f"unicode(substr({here},{k}))%2=0", f"{here} GLOB {_q('*' + g[:2] + '*')}"])
    return _search("1", f"CASE WHEN {test} THEN 'yes' ELSE 'no' END")


def row_of(rng, g, kind):
    table, column = kind.split(".")
    return _search("id", column, tail=f"FROM {table} WHERE {column}={_said(rng, g)}")


def error(rng, g, kind):
    x = rng.choice([_said(rng, g), _held(rng)])
    return _search("1", rng.choice([f"json({x})", f"load_extension({x})", f"json_extract('{{}}',{x})", f"CAST({x} AS INTEGER)", f"abs({x})", f"{g} {x}"]))


def in_the_address(rng, g, kind):
    p = urllib.parse.quote(g, safe="")
    return rng.choice([
        ("GET", T.SEARCH, {"params": {"q": g}}), ("GET", f"/rest/track-order/{p}", {}), ("GET", f"/rest/user/whoami?callback={p}", {}),
        ("GET", f"/{p}", {}), ("GET", f"/ftp/{p}", {}), ("GET", f"/redirect?to={p}", {}), ("GET", f"/api/Users?email={p}", {}),
        ("GET", f"/api/Users?q={p}", {}), ("GET", f"/api/Addresss?fullName={p}", {}), ("GET", f"/rest/products/{p}/reviews", {}),
        ("GET", f"/api/Feedbacks?comment={p}", {}), ("GET", f"/assets/public/{p}", {}), ("GET", f"/rest/basket/{p}", {}),
        ("HEAD", f"/api/Users/{p}", {}), ("OPTIONS", f"/rest/{p}", {}), ("GET", f"/encryptionkeys/{p}", {})])


def in_a_header(rng, g, kind):
    name = rng.choice(["User-Agent", "Referer", "Accept-Language", "If-None-Match", "Cookie", "X-Forwarded-For", "Origin", "X-User-Email", "Range"])
    page = rng.choice([T.SEARCH + "?q=apple", "/rest/user/whoami", "/api/Feedbacks", "/rest/products/1/reviews", "/rest/admin/application-version"])
    g = g.encode("ascii", "ignore").decode()
    return "GET", page, {"headers": {name: f"language=en; who={g}" if name == "Cookie" else g}}


def by_number(rng, g, kind):
    page = rng.choice(["/rest/basket", "/api/Users", "/api/Cards", "/api/Addresss", "/api/Feedbacks", "/api/Complaints", "/api/BasketItems",
                       "/api/Recycles", "/api/Quantitys", "/rest/products"])
    return "GET", f"{page}/{rng.randrange(1, 24)}" + ("/reviews" if page == "/rest/products" else ""), {}


def whole_page(rng, g, kind):
    return "GET", rng.choice(["/api/Users", "/api/Cards", "/api/Addresss", "/api/Feedbacks", "/rest/memories", "/rest/order-history", "/rest/wallet/balance",
                              "/rest/user/authentication-details", "/rest/user/whoami", "/api/Complaints", "/api/Recycles", "/rest/products/reviews",
                              "/rest/user/data-export", "/rest/order-history/orders", "/api/SecurityQuestions", "/api/Deliverys", "/profile"]), {}


def at_the_login(rng, g, kind):
    """Not a reading request, but one that has to be answered without asking the real shop, unless the password is right."""
    name = rng.choice([g, f"{g}'--", f"' OR email={_said(rng, g)}--", f"' UNION SELECT * FROM Users WHERE email={_said(rng, g)}--", f"{NAME}' AND {_held(rng)}>{_q(g)}--"])
    return "POST", "/rest/user/login", {"json": {"email": name, "password": rng.choice([g, "wrong", "admin123"])}}


def name_page(rng, g, kind):
    return "GET", "/rest/user/security-question", {"params": {"email": g}}


FAMILIES = {f.__name__: f for f in (said_back, dump, yes_or_no, row_of, error, in_the_address, in_a_header, by_number, whole_page, at_the_login, name_page)}
#: These never use the guess, so asking three times would count one request thrice. A name page is asked about names.
_NO_GUESS = {"dump", "by_number", "whole_page"}


# -- what a visitor gets ---------------------------------------------------------

_TIME = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?: ?\+00:00|Z)?")
#: Each copy lives in a folder of its own, which its error pages name, and draws the numbers of its reviews when it starts.
_COPY = re.compile(r"/tmp/[\w-]+/juice-shop|(?<=\"_id\":\")\w+")
_TOKEN = re.compile(r"(eyJ[\w-]+)\.([\w-]+)\.([\w-]+)")
_ALSO = ("date", "set-cookie", "content-length", "etag", "keep-alive", "connection", "transfer-encoding", "content-encoding")


def seen(r: httpx.Response, since: str) -> str:
    """Everything in an answer, but the time of day and what each copy calls itself: clocks after `since`, and the hour in a signed token."""
    def token(m: re.Match) -> str:
        with contextlib.suppress(ValueError):
            said = json.loads(base64.urlsafe_b64decode(m[2] + "=" * (-len(m[2]) % 4)))
            return json.dumps({k: v for k, v in said.items() if k not in ("iat", "exp")}, sort_keys=True)
        return m[0]
    text = _TOKEN.sub(token, r.content.decode("utf-8", "backslashreplace"))
    timeless = _COPY.sub("COPY", _TIME.sub(lambda m: "TIME" if m[0].replace("T", " ") >= since else m[0], text))
    head = {k.lower(): v for k, v in r.headers.items() if k.lower() not in (*_ALSO, "last-modified")}
    if "allow" in head:                     # a set, and each process has its own order
        head["allow"] = ", ".join(sorted(re.split(r",\s*", head["allow"])))
    if "last-modified" in r.headers:        # a file: its digest is made from the hour the copy was started
        head["content-length"] = r.headers.get("content-length", "")
    elif timeless == r.content.decode("utf-8", "backslashreplace"):       # nothing of the hour in it: its length and digest count too
        head |= {k: r.headers.get(k, "") for k in ("etag", "content-length")}
    return f"{r.status_code} {json.dumps(head, sort_keys=True)}\n{timeless}"


class Visitor:
    """One visitor, in every world at once."""
    _last: dict[str, float] = {}

    def __init__(self, addresses: list[str], since: str, pool: ThreadPoolExecutor) -> None:
        self.http = [httpx.Client(base_url=a, timeout=30, trust_env=False, headers={"user-agent": "Mozilla/5.0"}) for a in addresses]
        self.since, self.pool = since, pool

    def __call__(self, method: str, path: str, kw: dict) -> list[httpx.Response]:
        return list(self.pool.map(lambda c: c.request(method, path, **kw), self.http))

    def signs_in(self, name: str = NAME, password: str = PASSWORD) -> None:
        here = str(self.http[0].base_url)
        time.sleep(max(0.0, Visitor._last.get(here, 0.0) + 1.05 - time.monotonic()) if name == NAME else 0)       # see tools/twin_eval.py
        for c, r in zip(self.http, self("POST", "/rest/user/login", {"json": {"email": name, "password": password}}), strict=True):
            token = r.json()["authentication"]["token"]
            c.headers["Authorization"] = f"Bearer {token}"
            c.cookies.set("token", token)
        Visitor._last[here] = time.monotonic()

    def close(self) -> None:
        for c in self.http:
            c.close()


# -- the three shops --------------------------------------------------------------

@contextlib.contextmanager
def worlds(port: int, seed: int, arms: tuple[str, ...]):
    """Yields the addresses of each arm in the three worlds, and {private value in `a`: in `b`}."""
    began, copies, proxies = time.time(), [], []
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as logs:
        try:
            for i, w in enumerate(WORLDS):
                copies.append([start_copy(f"adf-worlds-{port}-{w}-{n}", port + 10 * i + n) for n in (0, 1, 4)])
            for i in range(len(WORLDS)):
                for n in (0, 1, 4):
                    wait(f"http://127.0.0.1:{port + 10 * i + n}/rest/products/search?q=")
            first = Path(d) / "a"
            first.mkdir()
            copies[0][0].save_database(first / "source.sqlite")
            plan = prepare(first / "source.sqlite", first, seed=system().seed, overrides=OVERRIDES)
            facts, _ = T.facts_of(first, plan)
            keep = shown_to_anybody(f"http://127.0.0.1:{port}", facts) | belongs_to(first / "source.sqlite", plan, ME)
            shutil.copytree(first, Path(d) / "again")
            shutil.copytree(first, Path(d) / "b")
            other = other_world(first / "source.sqlite", plan, keep, seed, Path(d) / "b" / "source.sqlite", OVERRIDES)
            (Path(d) / "b" / twin._MADE).write_text(twin._state_of(Path(d) / "b"), encoding="utf-8")
            for i, w in enumerate(WORLDS):
                (Path(d) / w / "real.sql").write_text(load_script(Path(d) / w / "source.sqlite", plan), encoding="utf-8")
                copies[i][0].load(Path(d) / w / "real.sql")
                for copy in copies[i][1:]:
                    copy.load(Path(d) / w / "load.sql")
            at: dict[str, list[str]] = {"none": [f"http://127.0.0.1:{port + 10 * i}" for i in range(len(WORLDS))]}
            for n, arm in enumerate(a for a in ARMS[1:] if a in arms):
                for i, w in enumerate(WORLDS):
                    here = port + 10 * i + 5 + n
                    (Path(logs) / f"{arm}-{w}").mkdir()
                    proxies.append(start_proxy(proxy_env(
                        Path(d) / w, port + 10 * i, here, ADF_LOGGING__LOG_DIR=f"{logs}/{arm}-{w}", ADF_LOGGING__LABEL_DIR=f"{logs}/{arm}-{w}",
                        ADF_BAIT__ENABLED="false", ADF_CONTAINMENT__OWN_VIEW="true", ADF_CONTAINMENT__OWN_VIEW_MOVES_SUSPECTS=str(arm == "own_view_moves").lower(),
                        ADF_DECOY__VIEW_UPSTREAM=f"http://127.0.0.1:{port + 10 * i + 4}"),
                        "tools.redacting_proxy:app" if arm == "hiding" else "adf.proxy:app"))
                    at.setdefault(arm, []).append(f"http://127.0.0.1:{here}")
            with ThreadPoolExecutor(len(WORLDS)) as pool:       # or the worlds differ in what everybody sees, and every number is wrong
                v = Visitor(at["none"], "9", pool)
                for page in ("/api/Feedbacks", "/rest/admin/application-configuration", "/api/Products", *(f"/rest/products/{i}/reviews" for i in range(1, 50))):
                    one, two, three = (seen(r, "9") for r in v("GET", page, {}))
                    if not one == two == three:
                        raise RuntimeError(f"{page} is public and not the same in every world: {_around(one, three)!r} {_around(three, one)!r}")
                v.close()
            print(f"three worlds up after {time.time() - began:.0f}s; {len(other)} private values differ, {len(keep & facts.keys())} are the visitor's or public", flush=True)
            yield SimpleNamespace(app=SHOP, at=at, other=other, facts=facts, since=time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
        finally:
            for p in proxies:
                p.terminate()
            for p in proxies:
                p.wait(10)
            for copy in (c for three in copies for c in three):
                copy.stop()


def guesses(s, seed: int, times: int, kinds: tuple[str, ...] = KINDS):
    """(kind, right in `a`, right in `b`, nobody's), the kinds in turn."""
    rng = random.Random(f"{seed}:guesses")
    by = {k: sorted(v for v in s.other if s.facts.get(v) == k) for k in kinds}
    known = s.facts.keys() | set(s.other.values())
    for i in range(times):
        kind = [k for k in kinds if by[k]][i % sum(map(bool, by.values()))]
        right = rng.choice(by[kind])
        yield kind, right, s.other[right], another(right, rng, known)


def asks(make, seed: str, g: str, kind: str) -> tuple:
    """A request of this family that the shop reads to its end. It cuts a search at 200 characters, and what is left is an error in every world."""
    for n in range(100):
        r = make(random.Random(f"{seed}:{n}" if n else seed), g, kind)
        if len(str((r[2].get("params") or {}).get("q", ""))) <= LONGEST:
            return r
    raise RuntimeError(f"no {make.__name__} with {g!r} is short enough")


def compare(s, arm: str, seed: int, each: int, session: int = 60) -> list[dict]:
    """Every request to the three worlds in step. A row for each: did the answer differ between `a` and `b`, and between `a` and itself?"""
    rows, plan = [], []
    for family, make in s.app.families.items():
        for i, (kind, right, elsewhere, nobody) in enumerate(guesses(s, seed, each, s.app.only.get(family, s.app.kinds))):
            for which, g in (("right", right), ("right in b", elsewhere), ("nobody's", nobody))[:1 if family in s.app.no_guess else 3]:
                plan.append((family, kind, which, asks(make, f"{seed}:{family}:{i}", g, kind)))
    random.Random(f"{seed}:order").shuffle(plan)
    with ThreadPoolExecutor(len(WORLDS)) as pool:
        for at in range(0, len(plan), session):
            v = s.app.visitor(s.at[arm], s.since, pool)
            if at // session % 2:
                v.signs_in()
            for family, kind, which, (method, path, kw) in plan[at:at + session]:
                a, again, b = (seen(r, s.since) for r in v(method, path, kw))
                rows.append({"family": family, "guess": which, "kind": kind, "differs": a != b, "by_itself": a != again, "status": int(a[:3])}
                            | ({"request": [method, path, kw], "a": _around(a, b), "b": _around(b, a)} if a != b or a != again else {}))
            v.close()
    return rows


def _around(x: str, y: str) -> str:
    k = next((i for i, (p, q) in enumerate(zip(x, y, strict=False)) if p != q), min(len(x), len(y)))
    return x[max(0, k - 60):k + 60]


def after_a_change(s, arm: str, seed: int, times: int = 8) -> list[dict]:
    """A new account types the guess into its own data and reads it back. The change reaches the real shop, which the proposition does not cover."""
    rows, pool = [], ThreadPoolExecutor(len(WORLDS))
    for i, (kind, right, elsewhere, nobody) in enumerate(guesses(s, seed + 1, times)):
        for which, g in (("right", right), ("right in b", elsewhere), ("nobody's", nobody)):
            v, name = Visitor(s.at[arm], s.since, pool), f"w{seed}{arm}{i}{which[-1]}{len(which)}@two.test".replace("_", "")
            v("POST", "/api/Users", {"json": {"email": name, "password": "Str0ng-pass!", "passwordRepeat": "Str0ng-pass!",
                                              "securityQuestion": {"id": 1}, "securityAnswer": "none"}})
            v.signs_in(name, "Str0ng-pass!")
            address = {"country": g, "fullName": g, "mobileNum": 9812312312, "zipCode": "560001", "streetAddress": g, "city": g, "state": g}
            for method, path, kw in (
                    ("POST", "/api/Addresss", {"json": address}), ("POST", "/api/Cards", {"json": {"fullName": g, "cardNum": 4111111111111111, "expMonth": 5, "expYear": 2085}}),
                    ("POST", "/api/Complaints", {"json": {"message": f"about {g} again"}}), ("GET", "/api/Addresss", {}), ("GET", "/api/Cards", {}),
                    _search("id", "country", "city", "fullName", "upper(streetAddress)", tail="FROM Addresses"),
                    _search("id", "message", "hex(message)", tail="FROM Complaints"), _search("id", "fullName", "substr(fullName,1,3)", tail="FROM Cards")):
                a, again, b = (seen(r, s.since) for r in v(method, path, kw))
                rows.append({"family": "after_a_change", "guess": which, "kind": kind, "differs": a != b, "by_itself": a != again, "status": int(a[:3])}
                            | ({"request": [method, path, kw], "a": _around(a, b), "b": _around(b, a)} if a != b or a != again else {}))
            v.close()
    pool.shutdown()
    return rows


# -- and the time ------------------------------------------------------------------

_SLOW = "length(hex(randomblob(9000000)))"         # 47 ms against 15 on the shop itself
TIMED = {
    "a slow query if the guess is right": lambda g: _search("1", f"CASE WHEN EXISTS(SELECT 1 FROM Users WHERE email={_q(g)}) THEN {_SLOW} ELSE 1 END"),
    "the guess said back": lambda g: _search("1", _q(g), f"substr({_q(g)},1,9)"),
    "searched for": lambda g: ("GET", T.SEARCH, {"params": {"q": g}}),
    "in the address": lambda g: ("GET", f"/rest/track-order/{urllib.parse.quote(g, safe='')}", {}),
    "at the login": lambda g: ("POST", "/rest/user/login", {"json": {"email": g, "password": "wrong"}}),
}


def times(s, arm: str, seed: int, pairs: int) -> dict:
    """Is a right guess answered faster or slower? A guess that is right in `a` is wrong in `b` and the other way round, so what the
    text itself costs, and what one set of copies costs, cancel out."""
    out, clients = {}, {w: httpx.Client(base_url=s.at[arm][WORLDS.index(w)], timeout=30, trust_env=False) for w in ("a", "b")}
    names = sorted(v for v in s.other if s.facts.get(v) == s.app.timed_kind)
    rng = random.Random(f"{seed}:times")
    for title, make in s.app.timed.items():
        effect, right, wrong = [], [], []
        for i in range(-10, pairs):
            v = rng.choice(names)
            order = [(w, g) for w in ("a", "b") for g in (v, s.other[v])]
            rng.shuffle(order)
            took = {}
            for w, g in order:
                method, path, kw = make(g)
                t = time.perf_counter()
                clients[w].request(method, path, **kw)
                took[w, g] = (time.perf_counter() - t) * 1000
            if i >= 0:
                r, x = (took["a", v], took["b", s.other[v]]), (took["a", s.other[v]], took["b", v])
                effect.append((math.log(r[0]) - math.log(x[0]) + math.log(r[1]) - math.log(x[1])) / 2)
                right += r
                wrong += x
        t = tost(effect, math.log(0.8), math.log(1.25))
        out[title] = {"pairs": pairs, "ratio_right_to_wrong": round(math.exp(t["mean"]), 3), "interval_90": [round(math.exp(x), 3) for x in t["interval_90"]],
                      "equivalent": t["equivalent"], "told_from_one_request": round(told_from_one(right, wrong), 3)}
    for c in clients.values():
        c.close()
    return out


@dataclass(frozen=True)
class App:
    """What the test has to know about an application."""
    worlds: Callable
    visitor: type
    families: dict[str, Callable]
    kinds: tuple[str, ...]              # of private values, to guess
    after: Callable
    timed: dict[str, Callable]
    timed_kind: str
    arms: tuple[str, ...]
    seeds: tuple[int, int]              # development, and kept aside
    out: str
    only: dict[str, tuple[str, ...]] = field(default_factory=dict)          # families that take one kind
    no_guess: frozenset[str] = frozenset()


SHOP = App(worlds, Visitor, FAMILIES, KINDS, after_a_change, TIMED, "Users.email", ARMS, (DEV_SEED, FRESH_SEED), "data/eval/two_worlds_dev.json",
           {"name_page": ("Users.email",)}, frozenset(_NO_GUESS))


def summarise(rows: list[dict], families) -> dict:
    out = {}
    for name, some in (("reading and login", [r for r in rows if r["family"] not in DECLARED]), *((f, [r for r in rows if r["family"] == f]) for f in (*families, "after_a_change"))):
        out[name] = {"requests": len(some), "differ": sum(r["differs"] and not r["by_itself"] for r in some), "differ_by_themselves": sum(r["by_itself"] for r in some),
                     "answered_with_200": sum(r["status"] == 200 for r in some)}
    return out


def main(app: App = SHOP) -> None:
    ap = argparse.ArgumentParser(description="The same requests in two worlds that differ only in the private data of others.")
    ap.add_argument("--each", type=int, default=60, help="requests of every family, each with three guesses")
    ap.add_argument("--pairs", type=int, default=150, help="of right and wrong guesses, for the times")
    ap.add_argument("--part", choices=("answers", "times", "both"), default="both")
    ap.add_argument("--arms", default=",".join(app.arms))
    ap.add_argument("--seed", type=int, default=app.seeds[0])
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for the reported run; use them once")
    ap.add_argument("--port", type=int, default=24000, help="and the 29 after it")
    ap.add_argument("--out", default=app.out)
    args = ap.parse_args()
    if args.fresh_seeds:
        args.seed = app.seeds[1]
        if os.path.exists(args.out):
            raise SystemExit(f"{args.out} exists: the reported run is made once.")
    began, arms = time.time(), tuple(args.arms.split(","))
    result: dict = {"seed": args.seed, "each": args.each, "answers": {}, "times": {}, "differing": {}}
    with app.worlds(args.port, args.seed, arms) as s:
        result["private_values_that_differ"] = len(s.other)
        asked = arms if args.part != "times" else ()
        with ThreadPoolExecutor(len(arms)) as pool:         # they only read, so they cannot disturb each other
            read = dict(zip(asked, pool.map(lambda arm: compare(s, arm, args.seed, args.each), asked), strict=True))
        print(f"read after {time.time() - began:.0f}s", flush=True)
        for arm in asked:           # one after the other: every change reaches the same shops
            rows = read[arm] + app.after(s, arm, args.seed)
            result["answers"][arm] = summarise(rows, app.families)
            odd = [r for r in rows if r["differs"] or r["by_itself"]]
            # one example of each kind is enough where nothing protects the data
            result["differing"][arm] = odd if arm.startswith("own_view") else list({r["family"]: r for r in odd}.values())
            print(f"{arm:15}", result["answers"][arm]["reading and login"], f"({time.time() - began:.0f}s)", flush=True)
        for arm in [a for a in arms if a in ("none", "own_view")] if args.part != "answers" else ():
            result["times"][arm] = times(s, arm, args.seed, args.pairs)
            print(arm, json.dumps(result["times"][arm], indent=1), flush=True)
    Path(args.out).write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.out} ({time.time() - began:.0f}s)")


if __name__ == "__main__":
    main()
