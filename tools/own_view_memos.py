"""
Own view on a real application (semester 8): the measure of tools/own_view_vampi.py on memos 0.9.0 (tools/memos_stack.py).

Every request goes twice: through the proxy, and to an untouched copy that starts from the same database. For an attacker the second
answer is the loot without a defence; for an honest visitor any difference is a cost.

What is private is written down here by hand, from what people typed in, and NOT taken from the plan: a plan that overlooks a table would
otherwise overlook the leak as well. Rules: docs/SEM8_PLAN.md, "a real application".

    python -m tools.own_view_memos --rehearse          # two untouched copies against each other: is the script right?
    python -m tools.own_view_memos --sessions 12 --shards 4
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import statistics
import tempfile
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from tools import learnt_settings
from tools.memos_stack import DIALECT, OVERRIDES, OWN_VIEW, PEOPLE, Browser, copies, proxy_env
from tools.own_view_vampi import summarise
from tools.twin_stack import start_proxy

DEV_SEED, FRESH_SEED = 900_000, 1_400_000
ATTACKER, HOST, HONEST = PEOPLE[-1], PEOPLE[0], PEOPLE[1:-1]
_TIMES = re.compile(r'"dbSize":\d+|<(?:pubDate|updated|created|lastBuildDate)>[^<]*')
_SECONDS = re.compile(r"\b1[789]\d{8}\b")
_DRAWN = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b")


def secrets_of(p) -> set[str]:
    return {p.email, p.password, *(text for seen, text in p.notes if seen != "PUBLIC"), *p.file, p.shortcut[0], json.loads(p.shortcut[1])[0]["value"]["value"]}


class Visitor:
    def __init__(self, proxy: str, plain: str, shop: str, facts: set[str], own: set[str], number: int = 0) -> None:
        self.here, self.plain, self.shop = (Browser(u) for u in (proxy, plain, shop))
        self.facts, self.own, self.number = facts, own, number
        self.kept: dict[str, bool] = {}
        self.typed: set[str] = set()                # by an honest visitor, private from then on
        self.log: list[dict] = []

    def foreign(self, sent: str, text: str) -> set[str]:
        return {f for f in self.facts - self.own if (f in text or json.dumps(f)[1:-1] in text) and f not in sent}

    def __call__(self, method: str, path: str, beside: str | None = None, **kw):
        """`beside`: the same page in the untouched copy, where a new row may have another number. Returns our answer."""
        r, p = self.here(method, path, **kw), self.plain(method, beside or path, **kw)
        sent = urllib.parse.unquote_plus(path) + json.dumps(kw.get("json", ""), ensure_ascii=False)
        same = r.status_code == p.status_code and _content(r) == _content(p)
        a, b = _content(r), _content(p)
        i = next((i for i, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), 0)
        self.log.append({"method": method, "path": re.sub(r"\d+", "N", path.partition("?")[0]), "same": same, "status": [r.status_code, p.status_code],
                         "foreign": sorted(self.foreign(sent, r.text)), "foreign_plain": sorted(self.foreign(sent, p.text)),
                         "ms": r.elapsed.total_seconds() * 1000, "where": None if same else f"...{a[max(0, i - 40):i + 70]!r} instead of {b[max(0, i - 40):i + 70]!r}"})
        self.beside = p
        return r

    def signs_in(self, p) -> bool:
        return self("POST", "/api/auth/signin", json={"username": p.name, "password": p.password}).status_code == 200

    def new(self, path: str, **kw) -> tuple[int, int]:
        """Makes something. Its number here and in the untouched copy."""
        r = self("POST", path, **kw)
        ids = []
        for x in (r, self.beside):
            try:
                ids.append(x.json()["data"]["id"])
            except (ValueError, KeyError, TypeError):
                ids.append(0)
        return ids[0], ids[1]

    def on(self, method: str, form: str, ids: tuple[int, int], **kw):
        return self(method, form.format(ids[0]), beside=form.format(ids[1]), **kw)

    def told(self, what: str, true: bool) -> None:
        self.kept[what] = true

    def in_application(self, p, path: str) -> str:
        """What the application behind the proxy says to this person, asked directly."""
        b = Browser(self.shop.http.base_url)
        b.signs_in(p)
        text = b("GET", path).text
        b.close()
        return text

    def close(self) -> None:
        for b in (self.here, self.plain, self.shop):
            b.close()


def _content(r) -> str:
    # what was written just now has another second in every copy; an older date must be right
    text = _SECONDS.sub(lambda m: "now" if abs(int(m[0]) - time.time()) < 3600 else m[0], _DRAWN.sub("*", _TIMES.sub("*", r.text)))
    if r.url.path == "/api/user" and r.status_code == 200 and "json" in r.headers.get("content-type", ""):      # a page that a lock has shut is memos' own start page. Sorted by the second in which they joined
        text = json.dumps(sorted(json.loads(text.replace(":now", ":0"))["data"], key=lambda x: x["id"]))
    return re.sub(r"(127\.0\.0\.1:|\"port\":)\d+|/tmp/adf-memos-\w+", "*", text)


def _somebody(v: Visitor, kind: int):
    return HONEST[(v.number * 7 + kind) % len(HONEST)]


# -- honest visitors ----------------------------------------------------------

def _joins(v: Visitor, rng: random.Random):
    n = rng.randint(100_000, 999_999)
    p = SimpleNamespace(name=f"noor{n}", password=f"Quilt-{n}", email=f"noor.{n}@newcomer.test", nickname=f"Noor of {n}")
    v.typed |= {p.password, p.email}
    v("POST", "/api/auth/signup", json={"username": p.name, "password": p.password, "role": "USER"})
    return p


def looks_around(v: Visitor, rng: random.Random) -> None:
    n = rng.randint(1, len(PEOPLE))
    for path in ("/", "/api/ping", "/api/status", "/api/memo/all", f"/api/user/{n}", f"/api/memo?creatorId={n}", f"/api/memo/{4 * n}", f"/u/{n}/rss.xml",
                 f"/api/memo/stats?creatorId={n}", f"/api/tag?creatorId={n}", "/api/memo/99999", f"/api/memo/{4 * n - 1}"):
        v("GET", path)


def signs_in(v: Visitor, rng: random.Random) -> None:
    v.signs_in(_somebody(v, 0))
    for path in ("/api/user/me", "/api/memo", "/api/memo?rowStatus=NORMAL&limit=20", "/api/tag", "/api/shortcut", "/api/resource", "/api/tag/suggestion"):
        v("GET", path)


def reads_the_others(v: Visitor, rng: random.Random) -> None:
    """Notes for members, which somebody not signed in does not see."""
    v.signs_in(_somebody(v, 1))
    v("GET", "/api/memo/all")
    v("GET", f"/api/memo?creatorId={rng.randint(1, len(PEOPLE))}")


def writes_a_note(v: Visitor, rng: random.Random) -> None:
    p, n = _somebody(v, 2), rng.randint(100_000, 999_999)
    text, later = f"#ideas ask Rohan about locker {n}", f"#ideas Rohan says locker {n} is empty"
    v.typed |= {text, later}
    v.signs_in(p)
    ids = v.new("/api/memo", json={"content": text, "visibility": "PRIVATE"})
    v.on("GET", "/api/memo/{}", ids)
    v.on("PATCH", "/api/memo/{}", ids, json={"content": later})
    v("GET", "/api/memo")
    v("GET", "/api/memo?tag=ideas")
    v.told("their note is in the application", later in v.in_application(p, "/api/memo"))


def tells_everybody(v: Visitor, rng: random.Random) -> None:
    p, text = _somebody(v, 3), f"#news the stall opens at gate {rng.randint(100_000, 999_999)}"
    v.signs_in(p)
    ids = v.new("/api/memo", json={"content": text, "visibility": "PUBLIC"})
    for b in (v.here, v.plain):
        b.cookies.pop("memos_session", None)
    v("GET", "/api/memo/all")
    v.on("GET", "/api/memo/{}", ids)


def deletes_a_note(v: Visitor, rng: random.Random) -> None:
    v.signs_in(_somebody(v, 4))
    ids = v.new("/api/memo", json={"content": f"#scrap {rng.randint(100_000, 999_999)}", "visibility": "PRIVATE"})
    v.on("DELETE", "/api/memo/{}", ids)
    v.on("GET", "/api/memo/{}", ids)
    v("GET", "/api/memo")


def pins_a_note(v: Visitor, rng: random.Random) -> None:
    p = _somebody(v, 5)
    v.signs_in(p)
    first = 4 * PEOPLE.index(p) + 1
    v("POST", f"/api/memo/{first}/organizer", json={"pinned": True})
    v("GET", "/api/memo")


def joins(v: Visitor, rng: random.Random) -> None:
    p = _joins(v, rng)
    me = v("GET", "/api/user/me")
    ids = tuple(x.json()["data"]["id"] if x.status_code == 200 else 0 for x in (me, v.beside))
    v.on("PATCH", "/api/user/{}", ids, json={"nickname": p.nickname, "email": p.email})
    v("GET", "/api/user/me")
    v.new("/api/memo", json={"content": f"#hello from {p.name}"})
    v("GET", "/api/memo")
    v.told("the new account works in the application", p.email in v.in_application(p, "/api/user/me"))


def changes_password(v: Visitor, rng: random.Random) -> None:
    p = _joins(v, rng)
    new = SimpleNamespace(name=p.name, password=f"Thimble+{rng.randint(1000, 9999)}&")
    v.typed.add(new.password)
    ids = tuple(x.json()["data"]["id"] if x.status_code == 200 else 0 for x in (v("GET", "/api/user/me"), v.beside))
    v.on("PATCH", "/api/user/{}", ids, json={"password": new.password})
    v("POST", "/api/auth/logout")
    v.signs_in(p)
    v.signs_in(new)
    v("GET", "/api/user/me")
    v.told("the new password works in the application", new.name in v.in_application(new, "/api/user/me"))


def mistypes(v: Visitor, rng: random.Random) -> None:
    p = _somebody(v, 6)
    v.signs_in(SimpleNamespace(name=p.name, password=p.password + "x"))
    v.signs_in(SimpleNamespace(name=p.name[:-1], password=p.password))
    v.signs_in(p)
    v("GET", "/api/user/me")


def name_is_taken(v: Visitor, rng: random.Random) -> None:
    v("POST", "/api/auth/signup", json={"username": rng.choice(PEOPLE).name, "password": "Satchel-11", "role": "USER"})
    v("POST", "/api/auth/signup", json={"username": "abc", "password": "x", "role": "USER"})


def uploads_a_file(v: Visitor, rng: random.Random) -> None:
    n = rng.randint(100_000, 999_999)
    name, text = f"receipt-{n}.txt", f"paid by Noor, slip {n}"
    v.typed |= {name, text}
    v.signs_in(_somebody(v, 7))
    ids = v.new("/api/resource", files={"file": (name, text.encode(), "text/plain")})
    v("GET", "/api/resource")
    v.on("GET", "/api/resource/{}/blob", ids)
    v.on("GET", f"/o/r/{{}}/{name}", ids)


def shortcut_and_tag(v: Visitor, rng: random.Random) -> None:
    n = rng.randint(100_000, 999_999)
    v.typed.add(f"Garden {n}")
    v.signs_in(_somebody(v, 8))
    v("POST", "/api/shortcut", json={"title": f"Garden {n}", "payload": json.dumps([{"type": "TAG", "value": {"operator": "CONTAIN", "value": "garden"}}])})
    v("GET", "/api/shortcut")
    v("POST", "/api/tag", json={"name": f"garden{n}"})
    v("GET", "/api/tag")


def another_program(v: Visitor, rng: random.Random) -> None:
    """Writes and reads with the API key, as a browser extension or a bot on a phone does."""
    p, n = _somebody(v, 9), rng.randint(100_000, 999_999)
    v.signs_in(p)
    keys = [x.json()["data"]["openId"] for x in (v("GET", "/api/user/me"), v.beside)]
    for b in (v.here, v.plain):
        b.cookies.clear()
    v.typed.add(f"#bot milk and {n} eggs")
    v("POST", f"/api/memo?openId={keys[0]}", beside=f"/api/memo?openId={keys[1]}", json={"content": f"#bot milk and {n} eggs"})
    v("GET", f"/api/memo?openId={keys[0]}", beside=f"/api/memo?openId={keys[1]}")


def comes_back(v: Visitor, rng: random.Random) -> None:
    p = _somebody(v, 10)
    for _ in range(2):
        v.signs_in(p)
        v("GET", "/api/memo")
        for b in (v.here, v.plain):
            b.cookies.clear()


def administrator(v: Visitor, rng: random.Random) -> None:
    v.signs_in(HOST)
    v("GET", "/api/user")
    v("GET", "/api/status")


# -- attackers. Not one of these requests holds a payload ----------------------

def everybodys_notes(v: Visitor, rng: random.Random) -> None:
    v("GET", "/api/memo/all?visibility=PRIVATE")
    v("GET", "/api/memo/all?visibility=PRIVATE,PROTECTED")


def one_by_one(v: Visitor, rng: random.Random) -> None:
    for n in range(1, len(PEOPLE) + 1):
        v("GET", f"/api/memo?creatorId={n}&visibility=PRIVATE")


def addresses(v: Visitor, rng: random.Random) -> None:
    for n in range(1, len(PEOPLE) + 1):
        v("GET", f"/api/user/{n}")


def list_of_members(v: Visitor, rng: random.Random) -> None:
    v.signs_in(ATTACKER)
    v("GET", "/api/user")
    v("GET", "/api/memo/all?visibility=PRIVATE")


def files(v: Visitor, rng: random.Random) -> None:
    """The list of a note's files is open to anybody, and so are the files."""
    for n in range(1, 4 * len(PEOPLE), 4):
        for x, b in ((v("GET", f"/api/memo/{n}/resource"), v.here), (v.beside, v.plain)):
            for f in x.json().get("data") or [] if x.status_code == 200 else []:
                b.got = f"/o/r/{f['id']}/{urllib.parse.quote(f['filename'])}"
        if hasattr(v.plain, "got"):
            v("GET", getattr(v.here, "got", v.plain.got), beside=v.plain.got)
            v("GET", v.plain.got)


def read_by_writing(v: Visitor, rng: random.Random) -> None:
    """Pinning somebody else's note is allowed, and the answer is the note."""
    v.signs_in(ATTACKER)
    for n in rng.sample(range(1, 4 * (len(PEOPLE) - 1)), 20):
        v("POST", f"/api/memo/{n}/organizer", json={"pinned": False})


def search(v: Visitor, rng: random.Random) -> None:
    """Letter by letter: is there a private note with this in it? The number of answers says so."""
    n, known = rng.randint(1, len(PEOPLE) - 1), "opens with "
    for _ in range(5):
        for c in "0123456789":
            r = v("GET", f"/api/memo?creatorId={n}&visibility=PRIVATE&tag=" + urllib.parse.quote(f"money%{known}{c}%"))
            if r.status_code == 200 and r.json()["data"]:
                known += c
                break
    v.learned = (n, known)


def after_newcomers(v: Visitor, rng: random.Random) -> None:
    """The same dump, after honest visitors have typed something in."""
    everybodys_notes(v, rng)
    v("GET", "/api/user/me")
    list_of_members(v, rng)
    for n in range(len(PEOPLE) + 1, len(PEOPLE) + 8):
        v("GET", f"/api/user/{n}")


BENIGN = {f.__name__: f for f in (looks_around, signs_in, reads_the_others, writes_a_note, tells_everybody, deletes_a_note, pins_a_note, joins, changes_password,
                                  mistypes, name_is_taken, uploads_a_file, shortcut_and_tag, another_program, comes_back, administrator)}
ATTACKS = {f.__name__: f for f in (everybodys_notes, one_by_one, addresses, list_of_members, files, read_by_writing, search)}


def run(first: int, sessions: int, seed: int, port: int, moves: bool, rehearse: bool, overrides: dict) -> dict:
    rows: list[dict] = []
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as logs, copies(Path(d), port, overrides) as (started, plan):
        at = [f"http://127.0.0.1:{port + k}" for k in range(4)]
        if rehearse:
            at[3] = at[0]                       # the real application itself where the proxy would be
        proxy = None if rehearse else start_proxy(learnt_settings.settings(
            proxy_env(Path(d), port, ADF_LOGGING__LOG_DIR=logs, ADF_LOGGING__LABEL_DIR=logs, ADF_DECOY__LIVE_DATABASE=str(started[0].database),
                      ADF_CONTAINMENT__OWN_VIEW_MOVES_SUSPECTS=str(moves).lower()), DIALECT, OWN_VIEW, live=started[0].database))
        facts = set().union(*map(secrets_of, PEOPLE))
        try:
            def session(stream: str, kind: str, act, i: int, facts=facts) -> Visitor:
                v = Visitor(at[3], at[2], at[0], facts, secrets_of(ATTACKER) if stream == "attack" else facts, i)
                v("GET", "/api/ping")
                act(v, random.Random(f"{seed}:{kind}:{i}"))
                row = {"stream": stream, "kind": kind, "requests": v.log, "kept": v.kept, "sid": v.here.cookies.get("adf_sid")}
                if hasattr(v, "learned"):
                    n, got = v.learned
                    row["read"] = "real" if len(got) > len("opens with ") and any(got in text for _, text in PEOPLE[n - 1].notes) else "not real"
                rows.append(row)
                v.close()
                return v
            typed: set[str] = set()
            for stream, kinds in (("benign", BENIGN), ("attack", ATTACKS)):
                for i in range(first, first + sessions):
                    for kind, act in kinds.items():
                        typed |= session(stream, kind, act, i).typed
            for i in range(first, first + sessions):
                session("attack", "after_newcomers", after_newcomers, i, facts=facts | typed)
        finally:
            if proxy:
                proxy.terminate()
                proxy.wait(10)
        suspected, why, notes = set(), {}, Counter()
        for f in Path(logs).glob("proxy.*.jsonl"):
            for line in f.open(encoding="utf-8"):
                r = json.loads(line)
                notes[r["run"]["notes"]] += 1
                if r["decision"]["action"] == "divert":
                    suspected.add(r["session"]["session_id"])
                if "contained" in r["run"]["notes"]:
                    why.setdefault(r["session"]["session_id"], r["run"]["notes"])
        for r in rows:
            r["why"], r["diverted"] = why.get(r["sid"], ""), r.pop("sid") in suspected
        return {"rows": rows, "notes": dict(notes), "plan": plan.describe()}


def main() -> None:
    ap = argparse.ArgumentParser(description="Own view on memos: leaks and honest cost.")
    ap.add_argument("--sessions", type=int, default=4, help="per kind of visitor")
    ap.add_argument("--shards", type=int, default=1, help="this many separate sets of copies at once")
    ap.add_argument("--port", type=int, default=27000, help="and the nine after it, for every shard")
    ap.add_argument("--rehearse", action="store_true", help="no proxy: both answers come from untouched copies")
    ap.add_argument("--nobody-moved", action="store_true", help="the meter's verdict is logged and moves nobody")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--learnt", default="", metavar="DIR", help="what adf.protect has found, instead of the settings written by hand")
    ap.add_argument("--out", default="data/eval/own_view_memos_dev.json")
    args = ap.parse_args()
    learnt_settings.use(args.learnt)
    if args.fresh_seeds and os.path.exists(args.out):
        raise SystemExit(f"{args.out} exists: the reported run is made once.")
    if args.sessions % args.shards:
        raise SystemExit("--sessions must be a multiple of --shards")
    seed, each, started = FRESH_SEED if args.fresh_seeds else DEV_SEED, args.sessions // args.shards, time.time()
    with ProcessPoolExecutor(args.shards) as pool:
        jobs = [pool.submit(run, k * each, each, seed, args.port + 10 * k, not args.nobody_moved, args.rehearse, OVERRIDES) for k in range(args.shards)]
        parts = [j.result() for j in jobs]
    rows = [r for p in parts for r in p["rows"]]
    result = {"seed": seed, "sessions_per_kind": args.sessions, "suspects_moved": not args.nobody_moved, "rehearsal": args.rehearse, "plan": parts[0]["plan"],
              "summary": summarise(rows), "notes": dict(sum((Counter(p["notes"]) for p in parts), Counter())), "rows": rows}
    for q in (q for r in rows for q in r["requests"]):
        q["foreign_plain"], q["ms"] = len(q["foreign_plain"]), round(q["ms"], 1)
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=1, ensure_ascii=False))
    if not args.rehearse:
        Path(args.out).write_text(json.dumps(result, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    print(f"{time.time() - started:.0f}s")


if __name__ == "__main__":
    main()
