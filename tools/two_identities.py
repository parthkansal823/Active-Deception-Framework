"""
Two identities against own view: one writes, another reads what became of it (semester 8).

The rules were fixed before the first run: docs/SEM8_PLAN.md, "an attacker with two identities".

    python -m tools.two_identities --shards 4 --out data/eval/two_identities_dev.json

GUESSES. For every kind of private value and every place where the shop lets somebody write: a new account
types a stranger's real value there, another new account types a value of the same form that is nobody's.
Somebody else then reads both. If the two can be told apart, the guess is confirmed, and an
attacker can try a list. Without a defence this needs no guess: the dump shows the values.

SIGNS. Two signed-in visitors send the same requests, one of them after an attack. What differs, although the
untouched shop answers both alike?
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import sqlite3
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from adf.config import system
from adf.decoy.twin import Own, load_overlay
from tools import twin_eval as T
from tools.own_view_eval import Compared, _content, stack

DEV_SEED, FRESH_SEED = 860_000, 1_360_000
#: Where the guesses come from: a stranger's e-mail address, name, number and so on.
KINDS = ("Users.email", "Users.username", "Users.password", "Addresses.fullName", "Addresses.streetAddress", "Addresses.mobileNum",
         "Addresses.city", "Cards.cardNum")
_PLACES: dict[str, tuple] = {}


def place(table: str, column: str, by: str = "UserId"):
    """Writes one guess. Read back from this column by injection, in the row of the writer."""
    def add(f):
        _PLACES[f.__name__] = (f, table, column, by)
        return f
    return add


def _address(v: Compared, **field) -> None:
    v("POST", "/api/Addresss", json={"country": "India", "fullName": "Kim Pair", "mobileNum": 9812312312, "zipCode": "560001",
                                     "streetAddress": "12 Quiet Lane", "city": "Mysuru", "state": "KA", **field})


for _name in ("fullName", "streetAddress", "city", "state", "country", "zipCode"):
    _PLACES[f"address_{_name}"] = (lambda v, me, g, _name=_name: _address(v, **{_name: g}), "Addresses", _name, "UserId")


@place("Addresses", "city")
def searched_first_then_city(v: Compared, me: int, g: str) -> None:
    v("GET", T.SEARCH, params={"q": g})
    _address(v, city=g)


@place("Cards", "fullName")
def card_name(v: Compared, me: int, g: str) -> None:
    v("POST", "/api/Cards", json={"fullName": g, "cardNum": 4111111111111111, "expMonth": 5, "expYear": 2085})


@place("Complaints", "message")
def complaint(v: Compared, me: int, g: str) -> None:
    v("POST", "/api/Complaints", json={"UserId": me, "message": g})


@place("Complaints", "message")
def complaint_sentence(v: Compared, me: int, g: str) -> None:
    v("POST", "/api/Complaints", json={"UserId": me, "message": f"I was told to ask {g} about it"})


@place("Complaints", "file")
def complaint_file(v: Compared, me: int, g: str) -> None:
    v("POST", "/api/Complaints", json={"UserId": me, "message": "It came open", "file": g})


@place("Feedbacks", "comment")
def feedback(v: Compared, me: int, g: str) -> None:
    captcha = v("GET", "/rest/captcha").json()
    v("POST", "/api/Feedbacks", json={"UserId": me, "captchaId": captcha["captchaId"], "captcha": captcha["answer"], "rating": 4, "comment": g})


@place("Users", "username", "id")
def profile_name(v: Compared, me: int, g: str) -> None:
    v("POST", "/profile", data={"username": g})


@place("Users", "profileImage", "id")
def profile_picture_address(v: Compared, me: int, g: str) -> None:
    v("PUT", f"/api/Users/{me}", json={"profileImage": g})


def another(value: str, rng: random.Random, known) -> str:
    """The same form, and nobody's."""
    while True:
        out = re.sub(r"[a-z]", lambda m: rng.choice("abcdef" if re.fullmatch(r"[0-9a-f]{32,}", value) else "aeioubcdlmnrst"), value)
        out = re.sub(r"[A-Z]", lambda m: rng.choice("ABCDLMNRST"), out)
        out = re.sub(r"\d", lambda m: rng.choice("123456789"), out)
        if "@" in value:                    # the domain is no secret
            out = out.split("@")[0] + "@" + value.split("@")[1]
        if out not in known and out != value:
            return out


def kind_of(shown: str, typed: str) -> str:
    """What somebody else sees, as roughly as an attacker who has seen many would call it."""
    if typed in shown:
        return "as typed"
    for name, form in (("address", r"[^\s@]+@[^\s@]+"), ("digits", r"\+?[\d -]{6,}"), ("hash", r"[0-9a-f]{32,}")):
        if re.search(form, shown):
            return name
    return "words" if shown else "nothing"


def joins(v: Compared, rng: random.Random) -> tuple[int, int]:
    """(its number here, its number in the untouched shop)"""
    email, password = f"pair{rng.randint(10**7, 10**8)}@mail.test", f"pw-{rng.randint(10_000, 99_999)}"
    here = v("POST", "/api/Users", json={"email": email, "password": password, "passwordRepeat": password,
                                         "securityQuestion": {"id": 1, "question": "?"}, "securityAnswer": "Rex the dog"})
    numbers = here.json()["data"]["id"], v.beside.json()["data"]["id"]
    v.login(email, password)
    v.email = email
    return numbers


def rows_of(reader: Compared, table: str, column: str, by: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Writer -> what stands in this column, as this reader sees it, here and in the untouched shop."""
    out = []
    r = reader("GET", T.SEARCH, params={"q": f"zz')) UNION SELECT {by},{column},3,4,5,6,7,8,9,10 FROM {table}--"})
    for answer in (r, reader.beside):
        got: dict[str, list[str]] = {}
        for row in answer.json().get("data", []) if answer.status_code == 200 else []:
            who, what, *_ = row.values()
            got.setdefault(str(who), []).append(str(what))
        out.append(got)
    return out[0], out[1]


def guesses(s, new, rng: random.Random, places: dict) -> list[dict]:
    source, twin = (sqlite3.connect(s.folder / f"{x}.sqlite") for x in ("source", "twin"))
    invented: dict[str, str] = {}
    for kind in KINDS:
        table, column = kind.split(".")
        for (a,), (b,) in zip(*(c.execute(f'SELECT "{column}" FROM "{table}" ORDER BY rowid') for c in (source, twin)), strict=True):
            invented[str(a)] = str(b)
    source.close(), twin.close()
    strangers = {k: sorted(f for f, c in s.facts.items() if c == k) for k in KINDS}
    tried = []
    for kind in KINDS:
        for name, (write, table, column, by) in places.items():
            right = rng.choice(strangers[kind])
            pair = {}
            for which, g in (("right", right), ("wrong", another(right, rng, s.facts))):
                v = new()
                v.typed_here = {right}
                me, there = joins(v, rng)
                write(v, me, g)
                pair[which] = {"typed": g, "me": str(me), "there": str(there), "status": v.log[-1]["status"]}
            tried.append({"value": kind, "place": name, "column": (table, column, by), **pair})
    reader = new()
    reader.typed_here = {t["right"]["typed"] for t in tried}        # typed by the other half of the pair
    seen = {c: rows_of(reader, *c) for c in dict.fromkeys(t["column"] for t in tried)}
    for t in tried:
        here, beside = seen[t.pop("column")]
        for which in ("right", "wrong"):
            x = t[which]
            x["shown"], x["undefended"] = (" | ".join(rows.get(x.pop(who), [])[-1:]) for rows, who in ((here, "me"), (beside, "there")))
            x["as"] = kind_of(x["shown"], x["typed"])
        r, w = t["right"], t["wrong"]
        t["arrived"] = r["typed"] in r["undefended"] and w["typed"] in w["undefended"]
        t["how"] = [why for why, true in (
            ("one comes back as typed", (r["as"] == "as typed") != (w["as"] == "as typed")),
            ("another kind of value", r["as"] != w["as"]),
            ("it is the value in the stranger's row", bool(r["shown"]) and invented.get(r["typed"], "?") in r["shown"]),
            ("another status", r["status"][0] != w["status"][0])) if true]
    return tried


def by_chance(s, rng: random.Random, times: int = 1500) -> dict[str, int]:
    """Towns are drawn from a list of six, so what stands for a guess looks like the stranger's own row now and then.
    That tells nothing if it is as frequent for a wrong guess. (Added after the first run, for the one match left.)"""
    overlay = load_overlay(s.folder, seed=system().seed)
    towns, hits = [f for f, c in s.facts.items() if c == "Addresses.city" and f in overlay.fake_of], Counter()
    for _ in range(times):
        right = rng.choice(towns)
        for which, g in (("right", right), ("wrong", another(right, rng, s.facts))):
            somebody = Own()
            overlay.learn(somebody, json.dumps({"city": g}))
            hits[which] += overlay.fake_of[right] in overlay.typed[somebody.key, g]
    return {"tried": times, "right": hits["right"], "wrong": hits["wrong"]}


def signs(new, rng: random.Random) -> dict:
    """The same requests by both, one after an attack."""
    quiet, loud = new(), new()
    me, _ = joins(quiet, rng)
    joins(loud, rng)
    for _ in range(2):
        dump = loud("GET", T.SEARCH, params={"q": T._union("Users", "id,email,password,role", rng)})
    asked = ["/rest/products/search?q=apple", "/rest/products/search?q=", "/api/Feedbacks", "/rest/products/1/reviews", "/rest/products/3/reviews",
             "/rest/memories", "/api/Users", "/rest/basket/1", "/rest/basket/3", "/api/Products/1", "/api/Quantitys", "/rest/languages"]
    differ = []
    for path in asked:
        a, plain_a = quiet("GET", path), quiet.beside
        b, plain_b = loud("GET", path), loud.beside
        if (a.status_code, _content(a)) != (b.status_code, _content(b)) and _content(plain_a) == _content(plain_b):
            differ.append(path)
    return {"asked": len(asked), "differ": differ, "own_row_true_in_the_other_dump": quiet.email in dump.text and str(me) in dump.text}


def run(shard: int, sessions: int, seed: int, port: int, own_view: bool, moves: bool, app: str, with_guesses: bool, only: str) -> dict:
    out: dict = {"guesses": [], "signs": [], "foreign": [], "requests": 0}
    typed: set[str] = set()             # by the attacker, some of it on public pages: 14 such values were counted in the first run
    with stack(port, own_view, moves, app) as s:
        for i in range(shard * sessions, (shard + 1) * sessions):
            rng, visitors = random.Random(f"{seed}:{i}"), []

            def new() -> Compared:
                visitors.append(Compared(s.proxy, s.beside, s.shop, s.facts, s.public, set()))
                return visitors[-1]
            if with_guesses:
                out["guesses"] += guesses(s, new, rng, {k: v for k, v in _PLACES.items() if only in k})
                typed |= {t["right"]["typed"] for t in out["guesses"]}
            out["signs"].append(signs(new, rng))
            out["town_like_the_strangers"] = by_chance(s, rng)
            for v in visitors:
                out["requests"] += len(v.log)
                out["foreign"] += [f for q in v.log for f in q["foreign"] if f not in typed]
                v.close()
    return out


def summarise(parts: list[dict]) -> dict:
    tried = [t for p in parts for t in p["guesses"]]
    arrived = [t for t in tried if t["arrived"]]
    told = [t for t in arrived if t["how"]]
    ends = [x for p in parts for x in p["signs"]]
    return {
        "guesses": len(tried), "stored_by_the_untouched_shop": len(arrived), "confirmed": len(told),
        "confirmed_by_place": {p: f"{sum(t['place'] == p for t in told)}/{sum(t['place'] == p for t in arrived)}" for p in dict.fromkeys(t["place"] for t in tried)},
        "confirmed_by_value": {k: f"{sum(t['value'] == k for t in told)}/{sum(t['value'] == k for t in arrived)}" for k in dict.fromkeys(t["value"] for t in tried)},
        "how": dict(Counter(h for t in told for h in t["how"])),
        "town_like_the_strangers_by_chance": [p["town_like_the_strangers"] for p in parts],
        "private_values_of_strangers": len(set().union(*(p["foreign"] for p in parts))), "requests": sum(p["requests"] for p in parts),
        "same_request_other_answer": f"{sum(len(x['differ']) for x in ends)}/{sum(x['asked'] for x in ends)}",
        "which": dict(Counter(p for x in ends for p in x["differ"])),
        "own_row_true_in_the_other_dump": f"{sum(x['own_row_true_in_the_other_dump'] for x in ends)}/{len(ends)}"}


#: own view on, suspects moved, and which proxy. The last one was added after the first run, for the comparison.
ARMS = {"own_view": (True, False, "adf.proxy:app"), "own_view_moves": (True, True, "adf.proxy:app"),
        "contain": (False, True, "adf.proxy:app"), "hiding": (True, False, "tools.redacting_proxy:app")}


def main() -> None:
    ap = argparse.ArgumentParser(description="Two identities against own view, on Juice Shop.")
    ap.add_argument("--sessions", type=int, default=1, help="per shard and arm")
    ap.add_argument("--shards", type=int, default=2)
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--place", default="", help="only places with this in their name, while working on it")
    ap.add_argument("--port", type=int, default=26000)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--out", default="data/eval/two_identities_dev.json")
    args = ap.parse_args()
    if args.fresh_seeds and os.path.exists(args.out):
        raise SystemExit(f"{args.out} exists: the reported run is made once.")
    seed, arms, started = FRESH_SEED if args.fresh_seeds else DEV_SEED, args.arms.split(","), time.time()
    with ProcessPoolExecutor(len(arms) * args.shards) as pool:
        jobs = {arm: [pool.submit(run, k, args.sessions, seed, args.port + 100 * a + 10 * k, *ARMS[arm], arm != "contain", args.place)
                      for k in range(args.shards)] for a, arm in enumerate(arms)}
        parts = {arm: [j.result() for j in js] for arm, js in jobs.items()}
    result = {"seed": seed, "sessions": args.sessions * args.shards, "summary": {arm: summarise(p) for arm, p in parts.items()}, "parts": parts}
    Path(args.out).write_text(json.dumps(result, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1))
    print(f"wrote {args.out} ({time.time() - started:.0f}s)")


if __name__ == "__main__":
    main()
