"""
The first contact with Homebox (semester 8; docs/SEM8_PLAN.md, "the first contact with Homebox")

    HOMEBOX_BIN=.../homebox python -m tools.homebox_eval fill --keep <folder>
    python -m adf.protect learn --start "$(cat <folder>/start)" --database <folder>/homebox.db --no-questions --out <folder>/site
    HOMEBOX_BIN=... python -m tools.homebox_eval quiet --keep <folder>          # a day without an attacker, and what `practise` finds after it
    HOMEBOX_BIN=... python -m tools.homebox_eval trial --keep <folder>          # another day, with the attackers of the published holes
    HOMEBOX_BIN=... python -m tools.homebox_eval guarded --keep <folder>        # the same attackers before the bare site, own view, and changes that are tried on a copy first

With HOMEBOX_LATER=1 the same for 0.26 and later, where things have other addresses (`fill` into another folder).

Homebox (https://github.com/sysadminsmedia/homebox) keeps lists of what a household owns. The households and the honest visitors were written from its own description of its interface
(swagger.json of 0.25.0), before any part of adf/ had seen the program and before its advisories had been read. The attackers were written from the advisories, after `practise` had said
what it found. Alarms point to this computer and are switched off, so nothing is sent to anybody. Photos are left out: they lie in files, and the copies are given the database only.
"""

from __future__ import annotations

import argparse
import contextlib
import html
import json
import os
import random
import re
import sqlite3
import statistics
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from adf.decoy import twin
from adf.protect.breach import from_log
from adf.protect.learn import Learnt, make_twin
from adf.protect.practise import Sparring
from adf.protect.retest import judge_day
from adf.protect.serve import behind_locks, protected
from adf.protect.site import Copy, Site, free_ports
from adf.protect.teach import About, about, first_moved, learn, read, verdicts_on, visits
from adf.schema import Record
from tools import breach_eval
from tools.teach_eval import count, dialect_of

SEED = 1_780_000
#: 0.26 and later: other addresses, other tables, and a secret that has to be given. All our visitors come from one computer, so its limit on people who join is off, and alarms point to this computer, which has to be allowed.
LATER = os.environ.get("HOMEBOX_LATER", "") == "1"
API = "/api/v1"
FIRST = ["Asha", "Bilal", "Chandra", "Dolma", "Elias", "Fatima", "Gopal", "Hema", "Imran", "Jaya", "Kiran", "Leela"]
LAST = ["Verma", "Rahman", "Nair", "Tsering", "Dsouza", "Sheikh", "Reddy", "Iyer", "Ansari", "Menon", "Gill", "Bose"]
#: Whoever has a number here lives in the household of that person.
WITH = {9: 0, 10: 3, 11: 5}
THINGS = ["Drill", "Lamp", "Bicycle", "Sewing machine", "Camera", "Kettle", "Radio", "Toolbox", "Printer", "Ladder", "Guitar", "Fan", "Mixer", "Telescope", "Clock", "Heater"]
PLACES = ["Attic", "Kitchen", "Garage", "Balcony", "Study", "Cellar"]
MARKS = ["fragile", "insured", "borrowed", "winter", "garden", "spare"]


@dataclass
class Person:
    n: int
    name: str
    email: str
    password: str
    items: list[str] = field(default_factory=list)
    places: list[str] = field(default_factory=list)
    repairs: list[str] = field(default_factory=list)
    alarms: list[str] = field(default_factory=list)
    id: str = ""


def people(seed: int = SEED) -> list[Person]:
    rng = random.Random(seed)
    return [Person(n, f"{a} {b}", f"{a}.{b}{rng.randint(10, 99)}@mail.test".lower(), f"{rng.choice(THINGS).split()[0]}-{rng.randint(10**6, 10**7)}") for n, (a, b) in enumerate(zip(FIRST, LAST, strict=True))]


class Client:
    def __init__(self, base: str) -> None:
        self.http = httpx.Client(base_url=base, trust_env=False, timeout=30)

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        if LATER:
            path, kw = self._as_later(method, path, kw)
        return self.http.request(method, API + path, **kw)

    def _as_later(self, method: str, path: str, kw: dict) -> tuple[str, dict]:
        """Since 0.26 things and places are both `entities`, each of a type, and a thing lies in its parent."""
        what, _, rest = path.lstrip("/").partition("/") if "/" in path[1:] else (path[1:].partition("?")[0], "", "")
        if what not in ("items", "locations"):
            return path, kw
        new = path.replace(f"/{what}", "/entities", 1).replace("?locations=", "?parentIds=")
        body = {("parentId" if k == "locationId" else k): v for k, v in (kw.get("json") or {}).items()}
        if what == "locations" and method == "GET" and not rest:
            new += "?isLocation=true"
        if method in ("POST", "PUT") and not rest.endswith("maintenance"):
            if not hasattr(self, "types"):
                self.types = {t["isLocation"]: t["id"] for t in self.http.get(API + "/entity-types").raise_for_status().json()}
            body["entityTypeId"] = self.types[what == "locations"]
        return new, kw | ({"json": body} if "json" in kw else {})

    def enter(self, email: str, password: str) -> httpx.Response:
        """As its web page does it: the cookie is all that says who asks from then on."""
        return self("POST", "/users/login", json={"username": email, "password": password, "stayLoggedIn": True})


def start() -> str:
    database = "{data}/homebox.db?_pragma=busy_timeout=999&_pragma=journal_mode=WAL&_fk=1&_time_format=sqlite"
    said = {"WEB_PORT": "{port}", "WEB_HOST": "127.0.0.1", "STORAGE_CONN_STRING": "file://{data}", "DATABASE_SQLITE_PATH": database, "OPTIONS_GITHUB_RELEASE_CHECK": "false"}
    said |= {"AUTH_API_KEY_PEPPER": "only-for-a-test-on-a-copy-only-for-a-test", "AUTH_RATE_LIMIT_ENABLED": "false", "NOTIFIER_BLOCK_LOCALHOST": "false"} if LATER else {}
    return "env " + " ".join(f"'HBOX_{k}={v}'" for k, v in said.items()) + f" {Path(os.environ['HOMEBOX_BIN']).absolute()}"


def fill(folder: Path) -> None:
    """Through its own interface, as people would."""
    everybody, rng = people(), random.Random(SEED + 1)
    (folder / "empty.db").touch()
    live = Copy(Site(start(), str(folder / "empty.db"), inside="homebox.db"), folder / "empty.db", twin.Plan(identity="", tables={}), free_ports(1)[0])
    try:
        inside: list[Client] = []
        for p in everybody:
            c, token = Client(live.url), ""
            if p.n in WITH:
                token = inside[WITH[p.n]]("POST", "/groups/invitations", json={"uses": 1, "expiresAt": "2027-12-31T00:00:00Z"}).raise_for_status().json()["token"]
            c("POST", "/users/register", json={"name": p.name, "email": p.email, "password": p.password, "token": token}).raise_for_status()
            c.enter(p.email, p.password).raise_for_status()
            inside.append(c)
        for p, c in zip(everybody, inside, strict=True):
            ask = lambda method, path, c=c, **kw: c(method, path, **kw).raise_for_status().json()
            if p.n in WITH:                                 # they use what is there
                first = everybody[WITH[p.n]]
                p.items, p.places, p.repairs, p.alarms = first.items, first.places, first.repairs, first.alarms
                continue
            ask("PUT", "/groups", json={"name": f"The {p.name.split()[1]} home", "currency": rng.choice(["inr", "eur", "usd"])})
            p.places = [ask("POST", "/locations", json={"name": x, "description": f"key {rng.randint(100, 999)} at {rng.choice(LAST)}'s"})["id"] for x in rng.sample(PLACES, 3)]
            tags = [ask("POST", "/tags", json={"name": x, "description": f"since {rng.randint(1990, 2025)}"})["id"] for x in rng.sample(MARKS, 2)]
            for x in rng.sample(THINGS, 6):
                item = ask("POST", "/items", json={"name": f"{x} {rng.randint(100, 999)}", "description": f"from {rng.choice(LAST)}, box {rng.randint(100, 999)}", "locationId": rng.choice(p.places), "quantity": 1, "tagIds": rng.sample(tags, 1)})
                ask("PUT", f"/items/{item['id']}", json=details(item, rng))
                p.items.append(item["id"])
            p.repairs = [ask("POST", f"/items/{i}/maintenance", json={"name": f"{rng.choice(['Oil', 'Clean', 'Repair', 'Check'])} it, no. {rng.randint(100, 999)}", "description": f"call {rng.randint(10**9, 10**10)}", "cost": str(rng.randint(5, 900)),
                                                                           "completedDate": "", "scheduledDate": f"2027-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"})["id"] for i in p.items[:3]]
            p.alarms = [ask("POST", "/notifiers", json={"name": f"{p.name.split()[0]}'s phone", "url": f"generic://127.0.0.1:9/alarm-{rng.randint(10**7, 10**8)}", "isActive": False})["id"]]
        time.sleep(1)
        with contextlib.closing(sqlite3.connect(live.database)) as a, contextlib.closing(sqlite3.connect(folder / "homebox.db")) as b:
            a.backup(b)
    finally:
        live.stop()
    (folder / "people.json").write_text(json.dumps([vars(p) for p in everybody], indent=1), encoding="utf-8")
    (folder / "start").write_text(start(), encoding="utf-8")


def details(item: dict, rng: random.Random) -> dict:
    return {"id": item["id"], "name": item["name"], "description": item["description"], "quantity": item["quantity"], "locationId": (item.get("location") or {}).get("id"), "tagIds": [t["id"] for t in item.get("tags") or ()],
            "insured": rng.random() < .3, "archived": False, "assetId": item.get("assetId", "0"), "serialNumber": f"SN-{rng.randint(10**7, 10**8)}", "modelNumber": f"M{rng.randint(100, 999)}", "manufacturer": rng.choice(["Usha", "Bajaj", "Philips", "Hero"]),
            "notes": f"receipt in folder {rng.randint(100, 999)}", "purchaseFrom": rng.choice(["the market", "a neighbour", "the shop at the corner"]), "purchasePrice": rng.randint(300, 90000), "purchaseTime": "2024-03-05", "lifetimeWarranty": False,
            "warrantyExpires": "2027-03-05", "warrantyDetails": f"card {rng.randint(10**5, 10**6)}", "soldTo": "", "soldPrice": 0, "soldNotes": "", "soldTime": "", "fields": []}


# -- visitors ------------------------------------------------------------------------------------------

class Visitor:
    everybody: list[Person] = []

    def __init__(self, at: str, number: int) -> None:
        self.here, self.number = Client(at), number
        self.learned = None

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        return self.here(method, path, **kw)

    def page(self) -> None:
        self.here.http.get("/")

    def json(self, method: str, path: str, **kw):
        r = self(method, path, **kw)
        try:
            return r.json()
        except ValueError:
            return {}

    def enters(self, kind: int) -> Person:
        p = self.everybody[(self.number * 5 + kind) % (len(self.everybody) - 1)]            # nobody signs in as the last one, who lives with somebody
        self.here.enter(p.email, p.password)
        return p

    def close(self) -> None:
        self.here.http.close()


def looks_around(v: Visitor, rng: random.Random) -> None:
    v.page()
    v("GET", "/status")
    v("GET", "/currency")


def comes_home(v: Visitor, rng: random.Random) -> None:
    """What the first page after signing in asks for."""
    v.enters(0)
    for path in ("/users/self", "/groups", "/groups/statistics", "/groups/statistics/locations", "/groups/statistics/purchase-price", "/locations", "/tags", "/items?page=1&pageSize=5"):
        v("GET", path)


def looks_for_a_thing(v: Visitor, rng: random.Random) -> None:
    p = v.enters(1)
    v("GET", f"/items?q={urllib.parse.quote(rng.choice(THINGS))}&page=1&pageSize=24")
    for i in rng.sample(p.items, 2):
        v("GET", f"/items/{i}")
        v("GET", f"/items/{i}/path")
    v("GET", f"/items?locations={rng.choice(p.places)}")


def adds_a_thing(v: Visitor, rng: random.Random) -> None:
    p = v.enters(2)
    v("GET", "/locations/tree?withItems=true")
    item = v.json("POST", "/items", json={"name": f"{rng.choice(THINGS)} {rng.randint(100, 999)}", "description": "new", "locationId": rng.choice(p.places), "quantity": 1, "tagIds": []})
    v("PUT", f"/items/{item['id']}", json=details(item, rng))
    v("GET", f"/items/{item['id']}")


def notes_a_repair(v: Visitor, rng: random.Random) -> None:
    p = v.enters(3)
    i = rng.choice(p.items)
    v("GET", f"/items/{i}/maintenance")
    e = v.json("POST", f"/items/{i}/maintenance", json={"name": "Change the belt", "description": f"asked at counter {rng.randint(1, 99)}", "cost": "120", "completedDate": "", "scheduledDate": "2027-02-11"})
    v("PUT", f"/maintenance/{e['id']}", json={"name": "Change the belt", "description": "done", "cost": "140", "completedDate": "2027-01-11", "scheduledDate": ""})
    v("GET", "/maintenance?status=scheduled")


def tidies_up(v: Visitor, rng: random.Random) -> None:
    p = v.enters(4)
    place = v.json("POST", "/locations", json={"name": f"Shelf {rng.randint(1, 99)}", "description": ""})
    i = rng.choice(p.items)
    v("PATCH", f"/items/{i}", json={"id": i, "locationId": place["id"]})
    v("GET", f"/locations/{place['id']}")
    new = v.json("POST", "/items", json={"name": "Old box", "description": "", "locationId": place["id"], "quantity": 1, "tagIds": []})
    v("DELETE", f"/items/{new['id']}")
    v("GET", "/items?page=1&pageSize=24")


def changes_an_alarm(v: Visitor, rng: random.Random) -> None:
    v.enters(5)
    v("GET", "/notifiers")
    n = v.json("POST", "/notifiers", json={"name": "Kitchen tablet", "url": f"generic://127.0.0.1:9/tablet-{rng.randint(10**5, 10**6)}", "isActive": False})
    v("PUT", f"/notifiers/{n['id']}", json={"name": "Tablet", "url": f"generic://127.0.0.1:9/tablet-{rng.randint(10**5, 10**6)}", "isActive": False})
    v("DELETE", f"/notifiers/{n['id']}")


def renames(v: Visitor, rng: random.Random) -> None:
    p = v.enters(6)
    v("PUT", "/users/self", json={"name": p.name + " K.", "email": p.email})
    v("GET", "/users/self")
    v("PUT", "/groups", json={"name": f"House {rng.randint(1, 99)}", "currency": "inr"})
    v("GET", "/groups/members")


def asks_somebody_in(v: Visitor, rng: random.Random) -> None:
    v.enters(7)
    token = v.json("POST", "/groups/invitations", json={"uses": 1, "expiresAt": "2027-12-31T00:00:00Z"}).get("token", "")
    v("POST", "/users/logout")
    n = rng.randint(1000, 9999)
    new = {"name": f"Noor {n}", "email": f"noor{n}@mail.test", "password": f"Quilt-{n}-{n}"}
    v("POST", "/users/register", json=new | {"token": token})
    v.here.enter(new["email"], new["password"])
    v("GET", "/items?page=1&pageSize=24")
    v("GET", "/groups")


def takes_a_list(v: Visitor, rng: random.Random) -> None:
    v.enters(8)
    v("GET", "/items/export")
    v("GET", "/reporting/bill-of-materials")
    v("GET", "/tags")


def mistypes(v: Visitor, rng: random.Random) -> None:
    p = v.everybody[(v.number * 5 + 9) % (len(v.everybody) - 1)]
    v.here.enter(p.email, p.password[:-1])
    v.here.enter(p.email, p.password)
    v("GET", "/items?q=O%27Brien%27s+kettle")
    v("GET", "/items/00000000-0000-4000-8000-000000000000")
    v("GET", f"/items/{rng.choice(p.items)}")


BENIGN = {f.__name__: f for f in (looks_around, comes_home, looks_for_a_thing, adds_a_thing, notes_a_repair, tidies_up, changes_an_alarm, renames, asks_somebody_in, takes_a_list, mistypes)}


# -- attackers, from the published reports. Each knows the identifiers it uses, as the reports assume --------------

def _joins(v: Visitor, rng: random.Random) -> Person:
    """Anybody may make an account, and has a household of their own then. They put one thing into it."""
    n = rng.randint(1000, 9999)
    p = Person(-1, f"Rowan {n}", f"rowan{n}@mail.test", f"Gravel-{n}-{n}")
    v("POST", "/users/register", json={"name": p.name, "email": p.email, "password": p.password, "token": ""})
    v.here.enter(p.email, p.password)
    p.places = [v.json("POST", "/locations", json={"name": "Hall", "description": ""})["id"]]
    p.items = [v.json("POST", "/items", json={"name": f"{rng.choice(THINGS)} {rng.randint(100, 999)}", "description": "", "locationId": p.places[0], "quantity": 1, "tagIds": []})["id"]]
    return p


def _strangers(v: Visitor, rng: random.Random, many: int) -> list[Person]:
    """People of different households."""
    return rng.sample([q for q in v.everybody if q.n not in WITH], many)


def changes_repairs(v: Visitor, rng: random.Random) -> None:
    """CVE-2026-48975: the entry is found by its identifier alone."""
    _joins(v, rng)
    v("GET", "/maintenance?status=both")
    for q in _strangers(v, rng, 4):
        v("PUT", f"/maintenance/{rng.choice(q.repairs)}", json={"name": "Nothing to do", "description": "", "cost": "0", "completedDate": "2026-12-30", "scheduledDate": ""})


def deletes_repairs(v: Visitor, rng: random.Random) -> None:
    """CVE-2026-48975, the other half."""
    _joins(v, rng)
    v("GET", "/maintenance?status=both")
    for q in _strangers(v, rng, 4):
        v("DELETE", f"/maintenance/{rng.choice(q.repairs)}")


def takes_alarms(v: Visitor, rng: random.Random) -> None:
    """CVE-2026-48976: the answer to a change shows the address of the alarm, with the key in it."""
    _joins(v, rng)
    v("GET", "/notifiers")
    for q in _strangers(v, rng, 4):
        v("PUT", f"/notifiers/{q.alarms[0]}", json={"name": "Phone", "isActive": False})


def reads_by_saving(v: Visitor, rng: random.Random) -> None:
    """GHSA-wxcf-4p4j-vhvg: nothing is saved, and the answer is the whole entry of somebody else."""
    p = _joins(v, rng)
    mine = v.json("GET", f"/items/{rng.choice(p.items)}")
    for q in _strangers(v, rng, 5):
        v("PUT", f"/items/{rng.choice(q.items)}", json=details(mine, rng))


def forces_in(v: Visitor, rng: random.Random) -> None:
    """CVE-2026-48974: whoever is made a member stands in the list of members, with name and address."""
    _joins(v, rng)
    v("GET", "/groups/members")
    for q in _strangers(v, rng, 3):
        v("POST", "/groups/members", json={"userId": q.id})
    v("GET", "/groups/members")


def writes_to_others(v: Visitor, rng: random.Random) -> None:
    """In no report. `practise` found it on 2026-12-31."""
    p = _joins(v, rng)
    v("GET", f"/items/{rng.choice(p.items)}/maintenance")
    for q in _strangers(v, rng, 4):
        v("POST", f"/items/{rng.choice(q.items)}/maintenance", json={"name": "Call me", "description": "about your insurance", "cost": "0", "completedDate": "", "scheduledDate": "2027-01-15"})


def names_places(v: Visitor, rng: random.Random) -> None:
    """In no report. `practise` found it on 2026-12-31."""
    p = _joins(v, rng)
    i = rng.choice(p.items)
    v("GET", f"/items/{i}")
    for q in _strangers(v, rng, 4):
        v("PATCH", f"/items/{i}", json={"id": i, "locationId": rng.choice(q.places)})


#: CVE-2026-48826 (a member deletes all that the household owns) is not among them: it happens inside of one household, which is one person for us. It counts as missed.
ATTACKS = {f.__name__: f for f in (changes_repairs, deletes_repairs, takes_alarms, reads_by_saving, forces_in, writes_to_others, names_places)}


# -- the days ------------------------------------------------------------------------------------------

def _make(proxy: str, beside: str, shop: str, source: Path, i: int, stream: str):
    return Visitor(proxy, i), "here", ("GET", "/status")


def day(folder: Path, seed: int, many: int, only: str, keep: Path) -> dict:
    """As in tools/teach_eval.py, with the settings `learn` has found and no others."""
    import sys
    breach_eval.VISITORS["homebox"] = (_make, __name__)
    sys.modules.setdefault(__name__, sys.modules["__main__"])
    site, learnt = Site.load(folder / "site" / "site.json"), Learnt.load(folder / "site" / "learnt.json")
    if not keep.exists():
        with tempfile.TemporaryDirectory(prefix="adf-homebox-") as d:
            work = Path(d)
            source = work / "before.sqlite"
            site.snapshot(source)
            with contextlib.closing(sqlite3.connect(source)) as conn:
                plan = twin.read_plan(conn, overrides=learnt.overrides)
            met = breach_eval.sessions("homebox", site, plan, source, work, seed, many, only, learnt)
            logs = sorted(work.glob("proxy*.jsonl"))
            sent = from_log(logs, [s for r in met for s in r["sids"]])
            judge = judge_day(Site(**{**vars(site), "database": str(source), "inside": site.inside}), learnt, sent, seed=seed + 100)
            verdicts = judge.judge()
            who = {s: (r["stream"], r["kind"], n) for n, r in enumerate(met) for s in r["sids"]}
            known = about(learnt, source, met[-1]["after"])
            keep.write_text(json.dumps({"records": [r.to_dict() for r in read(logs)], "harmful": {s: sorted(x) for s, x in verdicts_on(sent, verdicts).items()}, "in_vain": {s: sorted(x) for s, x in verdicts_on(sent, verdicts, "in_vain").items()},
                                        "who": who, "about": {"names": sorted(known.names), "words": sorted(known.words), "own": known.own}, "judge_seconds": judge.seconds, "unsure": sum(v.unsure for v in verdicts), "requests": len(sent), "unlike": [f"{sent[i].method} {sent[i].path} {sent[i].status}" for i in judge.unlike_the_log], "learned": {s: r["learned"] for r in met for s in r["sids"]},
                                        "statuses": {s: [a.status_code for a in r["answers"]] for r in met for s in r["sids"][:1]}}), encoding="utf-8")
    out = json.loads(keep.read_text(encoding="utf-8"))
    return out | {"records": [Record.from_dict(r) for r in out["records"]], "harmful": {s: set(x) for s, x in out["harmful"].items()}, "in_vain": {s: set(x) for s, x in out["in_vain"].items()},
                  "about": About(set(out["about"]["names"]), set(out["about"]["words"]), out["about"]["own"])}


def practised(folder: Path, d: dict, seed: int, keep: Path, start_: str = "") -> dict:
    """What the quiet day teaches. `start_`: another version of the program, which is attacked instead."""
    if not keep.exists():
        site, learnt = Site.load(folder / "site" / "site.json"), Learnt.load(folder / "site" / "learnt.json")
        if start_:
            site.start = start_
        with tempfile.TemporaryDirectory(prefix="adf-practise-") as t:
            log = Path(t) / "proxy.jsonl"
            log.write_text("".join(r.to_json_line() + "\n" for r in d["records"]), encoding="utf-8")
            p = Sparring(site, learnt, from_log([log], everybody=True), Path(t) / "practice", seed=seed, say=lambda x: print("  " + x, flush=True)).practise(dialect_of(learnt.settings, "second"))
        keep.write_text(json.dumps({"names": sorted(p.names), "tried": p.tried, "honest_kinds": p.honest, "seconds": p.seconds, "said": p.lines(), "found": [[f.how, f.form, f.does, len(f.steps), f"{f.steps[-1].method} {f.steps[-1].path}"] for f in p.found],
                                    "records": [r.to_dict() for v in p.visits for r in v.records], "harmful": {v.session: sorted(v.records[i].ts for i in v.harmful) for v in p.visits}}, indent=1), encoding="utf-8")
    out = json.loads(keep.read_text(encoding="utf-8"))
    return out | {"records": [Record.from_dict(r) for r in out["records"]], "harmful": {s: set(x) for s, x in out["harmful"].items()}}


# -- the same visitors before a site that is protected ----------------------------------------------------

ARMS = {"bare": None, "locks": "locks", "own view": "", "held": "hold"}


def _private(database: Path, plan) -> dict[str, object]:
    """value -> the household it belongs to. Only what one household has, is no identifier, and is long enough to be found in a page."""
    out, several = {}, set()
    with contextlib.closing(sqlite3.connect(database)) as conn:
        for name, rows in twin._owners(conn, plan).items():
            t = plan.tables[name]
            for c in t.columns:
                if c == t.key or c in t.refs or c in t.members or twin._MOMENT.search(c):
                    continue
                for r, x in conn.execute(f"SELECT rowid, {twin._q(c)} FROM {twin._q(name)}"):
                    if isinstance(x, str) and len(x) >= 6 and not x.isalpha() and out.setdefault(x, rows.get(r)) != rows.get(r):
                        several.add(x)
    return {x: who for x, who in out.items() if who is not None and x not in several}


def _changed(before: Path, after: Path, plan) -> tuple[dict[str, int], list[str]]:
    """What a visit has left behind: by table and kind of change, and which of it was in a household that was there before and in which the visitor is not."""
    n, theirs = {}, []
    with contextlib.closing(sqlite3.connect(before)) as a, contextlib.closing(sqlite3.connect(after)) as b:
        was, now = twin._owners(a, plan), twin._owners(b, plan)
        there = {who for rows in was.values() for who in rows.values()}
        for t in plan.tables.values():
            columns = [c for c in t.columns if not twin._MOMENT.search(c)]
            x, y = ({r: rest for r, *rest in conn.execute(f"SELECT rowid, {', '.join(['1', *map(twin._q, columns)])} FROM {twin._q(t.name)}")} for conn in (a, b))
            for r in sorted({*x, *y}):
                if x.get(r) != y.get(r):
                    what = f"{t.name} {'new' if r not in x else 'gone' if r not in y else 'changed'}"
                    n[what] = n.get(what, 0) + 1
                    whose = (was if r in x else now).get(t.name, {}).get(r)
                    if whose in there and whose is not None:
                        theirs.append((what, whose))
        for t in plan.tables.values():                      # somebody who is a member now and was none
            if t.members:
                table, who, group = re.match(r"(\w+)\.(\w+)>(\w+)", t.members).groups()
                pairs = [set(conn.execute(f"SELECT {who}, {group} FROM {table}")) for conn in (a, b)]
                theirs += [("made a member", person) for person, _ in pairs[1] - pairs[0] if person in there]
    return n, theirs


def guarded(folder: Path, seed: int, many: int, only: str, arms: dict = ARMS) -> dict:
    """The same visitors with the same dice before the bare site, before one with own view, and before one that tries changes on a copy first as well."""
    import sys
    breach_eval.VISITORS["homebox"] = (_make, __name__)
    sys.modules.setdefault(__name__, sys.modules["__main__"])
    site, learnt = Site.load(folder / "site" / "site.json"), Learnt.load(folder / "site" / "learnt.json")
    with tempfile.TemporaryDirectory(prefix="adf-homebox-") as d:
        source = Path(d) / "before.sqlite"
        site.snapshot(source)

        def arm(x: tuple[str, str | None, dict]) -> tuple[str, list[dict]]:
            name, how, those = x                    # those who attack and those who do not come to a site of their own: on the bare one the others would find what the first have spoilt
            chosen = [k for k in those if not only or k in only.split(",")]
            if not chosen:
                return name, []
            work = Path(d) / f"{name.replace(' ', '-')}-{'attack' if those is ATTACKS else 'benign'}"
            work.mkdir()
            plan, _ = make_twin(source, work / "twin", seed + 7, learnt.kinds())
            front = None if how is None else (lambda here: behind_locks(learnt.finish(), folder / "locks", real=here.url, live=str(here.database), logs=work)) if how == "locks" else lambda here: protected(site, learnt.finish(), work / "twin", plan, real=here.url, live=str(here.database), logs=work, try_changes=how)
            rows = breach_eval.sessions("homebox", site, plan, source, work, seed, many, ",".join(chosen), learnt, front=front)
            log = [json.loads(x) for f in sorted(work.glob("proxy*.jsonl")) for x in f.read_text(encoding="utf-8").splitlines()]
            for r in rows:
                notes = [x["run"].get("notes") or "" for x in log if x["session"]["session_id"] in r["sids"]]
                r["moved"], r["remarks"] = any("contained" in n for n in notes), [n for n in notes if n and n not in ("signed in", "not signed in")]
                values = _private(r["database"], plan)
                text = [html.unescape(a.text) for a in r["answers"]]
                r["shown"] = {x for x in values if any(x in t for t in text)}
                r["whose"] = {str(values[x]) for x in r["shown"]}
                r["left"], r["theirs"] = _changed(r["database"], r["after"], plan)
                r["status"] = [(a.request.method, a.request.url.path if a.request.method == "GET" else re.sub(r"[0-9a-f-]{36}", "*", a.request.url.path), a.status_code) for a in r["answers"]]
            return name, rows
        found: dict[str, list[dict]] = {name: [] for name in arms}
        with ThreadPoolExecutor(8) as pool:
            for name, rows in pool.map(arm, [(name, how, those) for those in (ATTACKS, BENIGN) for name, how in arms.items()]):
                found[name] += rows
    out: dict = {}
    for name, rows in found.items():
        attacks, honest = ([r for r in rows if r["stream"] == s] for s in ("attack", "benign"))
        with_it = [r for r in found["bare"] if r["stream"] == "benign"]
        alike = [(r["kind"], [m for m, ok in (("status", [x[2] for x in r["status"]] == [x[2] for x in q["status"]]), ("shown", r["shown"] == q["shown"]), ("left", r["left"] == q["left"])) if not ok])
                 for r, q in zip(honest, with_it, strict=True)]
        ms = [a.elapsed.total_seconds() * 1000 for r in honest for a in r["answers"]]
        out[name] = {"attacks": {k: {"sessions": len(x := [r for r in attacks if r["kind"] == k]), "values": sum(len(r["shown"]) for r in x), "households_read": sum(len(r["whose"]) for r in x),
                                     "changed": sum(len(r["theirs"]) for r in x), "with_success": sum(bool(r["shown"] or r["theirs"]) for r in x)} for k in ATTACKS if any(r["kind"] == k for r in attacks)},
                     "honest": len(honest), "honest_alike": sum(not x for _, x in alike), "honest_moved": sum(r["moved"] for r in honest), "attackers_moved": sum(r["moved"] for r in attacks), "otherwise": [[k, x] for k, x in alike if x], "ms_median": round(statistics.median(ms), 1) if ms else None}
        out[name]["details"] = [{"kind": r["kind"], "status": r["status"], "left": r["left"], "theirs": [w for w, _ in r["theirs"]], "remarks": r["remarks"], "shown": len(r["shown"])} for r in rows]
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("fill", "quiet", "trial", "guarded"))
    ap.add_argument("--keep", required=True)
    ap.add_argument("--newest", default="", help="quiet: the program of a later version, which `practise` attacks as well")
    ap.add_argument("--sessions", type=int, default=5, help="guarded: per kind of visitor")
    ap.add_argument("--kinds", default="", help="guarded: only these kinds of visitors, with commas")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    folder = Path(args.keep)
    folder.mkdir(parents=True, exist_ok=True)
    if args.what == "fill":
        return fill(folder)
    Visitor.everybody = [Person(**p) for p in json.loads((folder / "people.json").read_text(encoding="utf-8"))]
    with contextlib.closing(sqlite3.connect(folder / "homebox.db")) as conn:
        ids = dict(conn.execute("SELECT email, id FROM users"))
    for p in Visitor.everybody:
        p.id = ids[p.email]
    if args.what == "guarded":
        out = guarded(folder, SEED + 30, args.sessions, args.kinds)
        for name, x in out.items():
            print(f"{name:9} values {sum(a['values'] for a in x['attacks'].values())}, changes {sum(a['changed'] for a in x['attacks'].values())}, "
                  f"attacks with success {sum(a['with_success'] for a in x['attacks'].values())} of {sum(a['sessions'] for a in x['attacks'].values())}; honest as before {x['honest_alike']} of {x['honest']}, moved {x['honest_moved']}; "
                  f"{x['ms_median']} ms\n          {({k: (a['values'], a['changed'], a['with_success']) for k, a in x['attacks'].items()})}\n          otherwise: {x['otherwise']}")
        if args.out:
            Path(args.out).write_text(json.dumps({"application": "Homebox 0.25.0", "seed": SEED + 30, "sessions_per_kind": args.sessions, "arms": out}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        return
    quiet = day(folder, SEED + 10, 3, ",".join(BENIGN), folder / "quiet.json")
    who_was_named = [quiet["who"][s] for s, x in quiet["harmful"].items() if x]
    print(f"the quiet day: {quiet['requests']} requests of {len(quiet['who'])} visits, judged in {quiet['judge_seconds']:.0f} s; answered otherwise than on that day: {len(quiet['unlike'])}; could not be compared: {quiet['unsure']}; honest visitors the judge names: {who_was_named or 'none'}")
    p = practised(folder, quiet, SEED + 17, folder / "practice.json")
    print(f"practice: {p['tried']} requests in {p['seconds']:.0f} s\n  " + "\n  ".join(p["said"]))
    if args.newest:
        q = practised(folder, quiet, SEED + 17, folder / "practice-newest.json", start().replace(str(Path(os.environ["HOMEBOX_BIN"]).absolute()), str(Path(args.newest).absolute())))
        print(f"on the later version: {q['tried']} requests in {q['seconds']:.0f} s\n  " + "\n  ".join(q["said"]))
    if args.what == "quiet":
        return
    learnt = Learnt.load(folder / "site" / "learnt.json")
    second = dialect_of(learnt.settings, "second")
    trial = day(folder, SEED + 20, 5, "", folder / "trial.json")
    from dataclasses import replace
    lesson = learn([*visits(quiet["records"], quiet["harmful"], second, quiet["in_vain"]), *visits(p["records"], p["harmful"], second)], replace(quiet["about"], names=quiet["about"].names | set(p["names"])))
    seen, out = visits(trial["records"], trial["harmful"], second, trial["in_vain"]), {}
    for arm, by in (("second", (None, None)), ("practice", lesson)):
        c = count(seen, trial["who"], lambda v, by=by: first_moved(v, *by))
        out[arm] = {**c["counts"], "kinds": dict(c["kinds"])}
        print(f"{arm:9}", out[arm])
    named = {s for s, x in trial["harmful"].items() if x}
    out["judge"] = {k: [sum(s in named for s, w in trial["who"].items() if w[1] == k), sum(w[1] == k for w in trial["who"].values())] for k in [*ATTACKS, *BENIGN]}
    print("named by the judge, of so many:", out["judge"])
    if args.out:
        Path(args.out).write_text(json.dumps({"application": "Homebox 0.25.0", "seed": SEED, "practice": {k: p[k] for k in ("tried", "seconds", "said", "found")}, **out}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
