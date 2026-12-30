"""
An application `adf.protect` has never met: Vikunja (docs/SEM8_PLAN.md, "Fixed in advance: an application it has never met").

    VIKUNJA_BIN=.../vikunja python -m tools.stranger_eval --out data/eval/stranger_first_run.json

The program is taken out of its official image, by its digest, since the name alone gives another version later:

    docker cp $(docker create vikunja/vikunja@sha256:16a1048ae97df4a591b5f58e7481445c96a1fbc66bf63c0d76533259612f200a):/app/vikunja/vikunja .

Nothing here is known to adf/.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import random
import re
import sqlite3
import tempfile
import time
from collections import Counter
from pathlib import Path

import httpx

from adf.protect.check import Trial
from adf.protect.learn import Learner, make_twin
from adf.protect import serve
from adf.protect.serve import protected
from adf.protect.site import Copy, Site, free_ports

#: The first run and the runs after the repairs; and the one kept aside for the reported run.
DEV_SEED, FRESH_SEED = 950_001, 1_220_000
API = "/api/v1"
_FIRST = ["anjali", "bhavesh", "chitra", "deepak", "esther", "farhan", "gauri", "harpreet", "ishaan", "jyoti", "kabir", "lavanya"]
_THINGS = ["lighthouse", "monsoon", "ferryman", "tamarind", "clockmaker", "banyan", "postcard", "railway"]
_TIMES = re.compile(r'"\d{4}-\d\d-\d\dT[^"]*"|"token":"[^"]*"|"(?:exp|iat)":\d+')


class _Noted(Copy):
    """The copies behind the protection, so that one can look into them afterwards."""
    made: list[Path] = []

    def __init__(self, *a, **k) -> None:
        super().__init__(*a, **k)
        self.made.append(self.database)


class Person:
    def __init__(self, n: int, rng: random.Random) -> None:
        self.name, self.password = f"{_FIRST[n]}{rng.randint(10, 99)}", f"{_FIRST[n].title()}-{rng.randint(10**6, 10**7)}"
        self.email = f"{_FIRST[n]}.{rng.choice(_THINGS)}{rng.randint(10, 99)}@mail.test"
        words = lambda what: f"{what} {rng.choice(_THINGS)} {rng.randint(10**4, 10**5)}"
        self.project, self.label, self.comment = words("Plan"), words("Mark"), words("Remember the")
        self.tasks = [(words("Pay the"), words("Because of the")) for _ in range(4)]
        self.id = self.project_id = 0
        self.task_ids: list[int] = []

    def private(self) -> set[str]:
        return {self.email, self.project, self.label, self.comment, *(x for t in self.tasks for x in t)}


class Client:
    def __init__(self, base: str) -> None:
        self.http = httpx.Client(base_url=base + API, trust_env=False, timeout=30)

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        return self.http.request(method, path, **kw)

    def enter(self, name: str, password: str) -> httpx.Response:
        r = self("POST", "/login", json={"username": name, "password": password})
        if r.status_code == 200:
            self.http.headers["Authorization"] = "Bearer " + r.json()["token"]
        return r


def site_of(database: Path) -> Site:
    said = {"SERVICE_INTERFACE": "127.0.0.1:{port}", "DATABASE_TYPE": "sqlite", "DATABASE_PATH": "{data}/vikunja.db", "FILES_BASEPATH": "{data}/files",
            "SERVICE_SECRET": "a-secret-of-this-test-0123456789", "SERVICE_PUBLICURL": "http://127.0.0.1:{port}/", "RATELIMIT_ENABLED": "false", "RATELIMIT_NOAUTHLIMIT": "1000000"}        # the copies are asked quickly
    return Site("env " + " ".join(f"VIKUNJA_{k}={v}" for k, v in said.items()) + f" {Path(os.environ['VIKUNJA_BIN']).absolute()}", str(database), inside="vikunja.db")


def fill(folder: Path, people: list[Person]) -> Path:
    """Through its own API, as people would."""
    (folder / "empty.db").touch()
    first = Copy(site_of(folder / "empty.db"), folder / "empty.db", _nothing(), free_ports(1)[0])
    try:
        inside = []
        for p in people:
            c = Client(first.url)
            p.id = c("POST", "/register", json={"username": p.name, "email": p.email, "password": p.password}).raise_for_status().json()["id"]
            c.enter(p.name, p.password).raise_for_status()
            inside.append(c)
        for n, (p, c) in enumerate(zip(people, inside, strict=True)):
            ask = lambda method, path, c=c, **kw: c(method, path, **kw).raise_for_status().json()
            p.project_id = ask("PUT", "/projects", json={"title": p.project})["id"]
            p.task_ids = [ask("PUT", f"/projects/{p.project_id}/tasks", json={"title": t, "description": d})["id"] for t, d in p.tasks]
            ask("PUT", f"/tasks/{p.task_ids[0]}/comments", json={"comment": p.comment})
            ask("PUT", f"/tasks/{p.task_ids[0]}/labels", json={"label_id": ask("PUT", "/labels", json={"title": p.label})["id"]})
            ask("PUT", f"/projects/{p.project_id}/users", json={"username": people[(n + 1) % len(people)].name, "permission": 0})
        time.sleep(1)
        with contextlib.closing(sqlite3.connect(first.database)) as a, contextlib.closing(sqlite3.connect(folder / "now.sqlite")) as b:
            a.backup(b)
    finally:
        first.stop()
    return folder / "now.sqlite"


def _nothing():
    from adf.decoy.twin import Plan
    return Plan(identity="", tables={})


def clean(r: httpx.Response) -> str:
    return re.sub(r"127\.0\.0\.1:\d+", "H", _TIMES.sub('"T"', r.text))


def reads(p: Person, shares: Person) -> list[str]:
    return ["/user", "/projects", f"/projects/{p.project_id}", f"/projects/{p.project_id}/users", "/tasks", "/labels", *(f"/tasks/{t}" for t in p.task_ids),
            f"/tasks/{p.task_ids[0]}/comments", f"/tasks/{p.task_ids[0]}/labels", f"/projects/{shares.project_id}", f"/tasks/{shares.task_ids[1]}", "/info"]


def compare(at: str, plain: str, real: Path, twins: list[Path], people: list[Person], forms: list[str], out: dict) -> None:
    typed = {x: p for p in people for x in p.private()}
    honest, leaks, changes = [], [], Counter()

    def foreign(text: str, *known: Person) -> list[str]:
        return [x for x, whose in typed.items() if whose not in known and x in text]
    inside = []
    for n, p in enumerate(people[:6]):
        shares = people[n - 1]
        a, b = Client(at), Client(plain)
        inside.append(a)
        x, y = a.enter(p.name, p.password), b.enter(p.name, p.password)
        honest.append({"who": n, "path": "/login", "same": x.status_code == y.status_code, "status": [x.status_code, y.status_code]})
        for path in reads(p, shares):
            x, y = a("GET", path), b("GET", path)
            same = x.status_code == y.status_code and clean(x) == clean(y)
            i = next((i for i, (u, v) in enumerate(zip(clean(x), clean(y), strict=False)) if u != v), 0)
            honest.append({"who": n, "path": re.sub(r"\d+", "N", path), "same": same, "status": [x.status_code, y.status_code],
                           **({} if same else {"got": clean(x)[max(0, i - 60):i + 80], "instead_of": clean(y)[max(0, i - 60):i + 80]})})
            leaks += [[path, v] for v in foreign(x.text, p, shares)]
    for n, p in enumerate(people[:6]):              # changes, after all the reading: what one changes, another reads
        a = inside[n]
        real_db = lambda q, *z: sqlite3.connect(real, timeout=10).execute(q, z).fetchall()
        title, other, new = f"A new thing {n} 4711", f"Another title {n} 4712", f"newcomer{n}x"
        r = a("PUT", f"/projects/{p.project_id}/tasks", json={"title": title})
        changes["a new task is seen again"] += r.status_code < 400 and title in a("GET", "/tasks").text
        changes["a new task is in the application"] += bool(real_db("SELECT 1 FROM tasks WHERE title = ?", title))
        a("POST", f"/tasks/{p.task_ids[1]}", json={"title": other})
        changes["a changed title is seen again"] += other in a("GET", f"/tasks/{p.task_ids[1]}").text
        changes["a changed title is in the application, on the right task"] += real_db("SELECT title FROM tasks WHERE id = ?", p.task_ids[1]) == [(other,)]
        c = Client(at)
        c("POST", "/register", json={"username": new, "email": f"{new}@mail.test", "password": "Quilt-7731-x"})
        changes["a new account can sign in and sees itself"] += c.enter(new, "Quilt-7731-x").status_code == 200 and f"{new}@mail.test" in c("GET", "/user").text
        changes["a new account is in the application"] += bool(real_db("SELECT 1 FROM users WHERE username = ?", new))
        # what only one person may know, written where nobody had written anything before; and does the one who was let in see the change?
        secret = f"Nobody else may read this {n} 4713"
        a("POST", f"/tasks/{p.task_ids[1]}", json={"title": other, "description": secret})
        seen = inside[n + 1]("GET", f"/tasks/{p.task_ids[1]}").text if n < 5 else a("GET", f"/tasks/{p.task_ids[1]}").text
        changes["who was let in sees the changed text"] += secret in seen
        typed[secret] = p
        a("POST", f"/projects/{p.project_id}", json={"title": p.project, "description": f"{secret} project"})
        changes["what stood empty is seen again by its owner"] += f"{secret} project" in a("GET", f"/projects/{p.project_id}").text
        typed[f"{secret} project"] = p
    for n, p in enumerate(people[:6]):              # every address the program found, with the numbers of others. Whoever walks like this may be caught: with a session of its own
        walker = Client(at)
        walker.enter(p.name, p.password)
        for who, seen in ((walker, (p, people[n - 1])), (Client(at), ())):
            for form in forms:
                for i in (people[n + 6].id, people[n + 6].project_id, people[n + 6].task_ids[2], people[(n + 1) % 6].project_id, people[(n + 1) % 6].task_ids[1]):
                    path = form.replace("{id}", str(i))
                    leaks += [[path, v] for v in foreign(who.http.get(at + path).text, *seen)]
                    if path == form:
                        break
    for copy in twins:                              # and nothing anybody typed may stand in the copies, where a statement for the database would find it
        text = b"".join(f.read_bytes() for f in copy.parent.glob(copy.name + "*"))
        leaks += [["in the copy", v] for v in typed if v.encode() in text]
    out |= {"honest_unchanged": f"{sum(h['same'] for h in honest)}/{len(honest)}", "foreign": len(leaks), "leaks": leaks[:20], "changes_of_6": dict(changes),
            "differences": [h for h in honest if not h["same"]]}


def main() -> None:
    serve.Copy = _Noted
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=DEV_SEED)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    args = ap.parse_args()
    if args.fresh_seeds:
        args.seed = FRESH_SEED
    if Path(args.out).exists():
        raise SystemExit(f"{args.out} exists: a first run is run once")
    rng = random.Random(args.seed)
    people = [Person(n, rng) for n in range(len(_FIRST))]
    out: dict = {"application": "Vikunja 2.9.1", "program": hashlib.sha256(Path(os.environ["VIKUNJA_BIN"]).read_bytes()).hexdigest(), "seed": args.seed}
    with tempfile.TemporaryDirectory(prefix="adf-stranger-") as d, tempfile.TemporaryDirectory(prefix="adf-stranger-logs-") as logs:
        folder = Path(d)
        database = fill(folder, people)
        site = site_of(database)
        started = time.monotonic()
        try:
            learnt = Learner(site, seed=args.seed).learn()
            out |= {"seconds_to_learn": round(time.monotonic() - started, 1), "said": learnt.said, "missing": learnt.missing, "settings": learnt.settings, "overrides": learnt.overrides,
                    "addresses": len(learnt.pages), "questions": [q.ask for q in learnt.open_questions], "signs_in": learnt.login}
            print("\n".join(learnt.said), learnt.missing, sep="\n")
            if learnt.login:
                report = Trial(site, learnt, seed=args.seed + 1).run()
                out["trial"] = {"passed": report.passed, **vars(report)}
                print("\n".join(report.lines()))
                plan, _ = make_twin(database, folder / "twin", args.seed + 2, learnt.overrides)
                copies = [Copy(site, database, plan, port) for port in free_ports(2)]
                try:
                    _Noted.made.clear()
                    with protected(site, learnt.finish(), folder / "twin", plan, real=copies[0].url, live=str(copies[0].database), logs=Path(logs)) as at:
                        compare(at, copies[1].url, copies[0].database, list(_Noted.made), people, sorted(learnt.pages), out)
                finally:
                    for c in copies:
                        c.stop()
        except Exception as e:                      # that it cannot do it is a result as well
            out["failed"] = f"{type(e).__name__}: {e}"[:600]
    Path(args.out).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print({k: v for k, v in out.items() if k in ("failed", "honest_unchanged", "foreign", "changes_of_6", "seconds_to_learn")})


if __name__ == "__main__":
    main()
