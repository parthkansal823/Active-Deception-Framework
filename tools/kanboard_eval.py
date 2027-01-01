"""
The first contact with Kanboard (semester 8; docs/SEM8_PLAN.md, "the first contact with Kanboard")

    KANBOARD_DIR=.../kanboard-1.2.29 python -m tools.kanboard_eval fill --keep <folder>
    python -m adf.protect learn --start "$(cat <folder>/start)" --database <folder>/db.sqlite --no-questions --out <folder>/site
    KANBOARD_DIR=... python -m tools.kanboard_eval quiet --keep <folder>          # a day without an attacker, and what `practise` finds after it
    KANBOARD_DIR=... python -m tools.kanboard_eval trial --keep <folder>          # another day, with the attackers of the published holes

Kanboard (https://github.com/kanboard/kanboard) keeps the tasks of teams. It is the sixth application and unlike the five before: written in PHP, its pages are made on the server and have no interface of their own beside
them, every address is `/` with the page in the query (`/?controller=TaskViewController&action=show&task_id=7`), and every form holds a secret that the program gave out with the page before.

The teams and the honest visitors were written from its pages, as a browser shows them, before any part of adf/ had seen the program. They fill in forms as a browser does: the page first, and then all that stands in
its form. Files are left out: they lie beside the database, and the copies are given the database only.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import re
import shlex
import sqlite3
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

from adf.decoy import twin
from adf.protect.site import Copy, Site, free_ports
from tools.homebox_eval import day, practised

SEED = 2_010_000
NAMES = ["Asha Verma", "Bilal Rahman", "Chandra Nair", "Dolma Tsering", "Elias Dsouza", "Fatima Sheikh", "Gopal Reddy", "Hema Iyer", "Imran Ansari", "Jaya Menon", "Kiran Gill", "Leela Bose"]
#: project -> who leads it, who works in it, who may only look. Everybody but the last one is in two at most, and nobody in all.
TEAMS = {"Roof of the school": (0, [1, 2], []), "Spring fair": (3, [4], [5]), "New water pumps": (6, [7, 8], []), "Library move": (9, [1, 10], [4])}
JOBS = ["Call the painter", "Order the pipes", "Ask for three offers", "Count the chairs", "Write to the parents", "Check the ladder", "Book the hall", "Pay the deposit", "Label the boxes", "Test the pump"]
STEPS = ["find the number", "ask for the price", "send the letter", "wait for the answer", "put it in the folder"]


def link(controller: str, action: str, **more) -> str:
    return "/?" + urllib.parse.urlencode({"controller": controller, "action": action, **more})


@dataclass
class Person:
    n: int
    name: str
    username: str
    email: str
    password: str
    leads: list[int] = field(default_factory=list)          # projects
    works: list[int] = field(default_factory=list)
    looks: list[int] = field(default_factory=list)
    own: int = 0                                            # a project nobody else sees
    tasks: dict[str, list[int]] = field(default_factory=dict)
    id: int = 0


def people(seed: int = SEED) -> list[Person]:
    rng = random.Random(seed)
    return [Person(n, name, name.split()[0].lower(), f"{name.replace(' ', '.')}{rng.randint(10, 99)}@mail.test".lower(), f"{rng.choice(STEPS).split()[0]}-{rng.randint(10**6, 10**7)}") for n, name in enumerate(NAMES)]


def filled(form, **values) -> dict[str, str]:
    """What a browser would send of this form."""
    out = {}
    for x in form.find_all(["input", "select", "textarea"]):
        name, kind = x.get("name"), (x.get("type") or "").lower()
        if not name or kind in ("submit", "button", "file") or kind in ("checkbox", "radio") and not x.has_attr("checked"):
            continue
        if x.name == "select":
            chosen = x.find("option", selected=True) or x.find("option")
            out[name] = chosen.get("value", "") if chosen else ""
        else:
            out[name] = x.text.lstrip("\n") if x.name == "textarea" else x.get("value", "on" if kind in ("checkbox", "radio") else "")
    return {k: v for k, v in out.items() if not (k.endswith("[]") and not v)} | values


class Client:
    def __init__(self, base: str) -> None:
        self.http = httpx.Client(base_url=base, trust_env=False, timeout=60, follow_redirects=True)

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        return self.http.request(method, path, **kw)

    def sends(self, page: str, to: str, window: bool = True, /, **values) -> httpx.Response:
        """Opens the page, fills in the form whose address has `to` in it, and sends it. Most forms open in a window on the page that is there, and its script says so to the server and goes where it is told."""
        says = {"headers": {"X-Requested-With": "XMLHttpRequest"}} if window else {}
        r = self("GET", page, **says)
        form = next((f for f in BeautifulSoup(r.text, "html.parser").find_all("form") if to in (f.get("action") or "")), None)
        if form is None:                                    # not for them, or not there: a browser shows what came, and that is all
            return r
        return self._goes_on(self("POST", form["action"], data=filled(form, **values), **says))

    def follows(self, page: str, to: str) -> httpx.Response:
        """Opens a window that asks whether they are sure, and says yes. Kanboard puts its secret into the links that change something."""
        r = self("GET", page, headers={"X-Requested-With": "XMLHttpRequest"})
        found = next((x for a in BeautifulSoup(r.text, "html.parser").find_all(True) for x in map(str, a.attrs.values()) if to in x), None)
        found = json.loads(found)["url"] if found and found.startswith("{") else found
        return self._goes_on(self("GET", found, headers={"X-Requested-With": "XMLHttpRequest"})) if found else r

    def _goes_on(self, r: httpx.Response) -> httpx.Response:
        to = r.headers.get("x-ajax-redirect", "")
        return self("GET", to) if to and to != "self" else r

    def enter(self, username: str, password: str) -> httpx.Response:
        return self.sends("/", "action=check", False, username=username, password=password)


def start() -> str:
    return f"env DATA_DIR={{data}} PHP_CLI_SERVER_WORKERS=3 php -S 127.0.0.1:{{port}} -t {shlex.quote(str(Path(os.environ['KANBOARD_DIR']).absolute()))}"


def fill(folder: Path, seed: int = SEED) -> None:
    """Through its own pages, as people would."""
    everybody, rng = people(seed), random.Random(seed + 1)
    (folder / "empty.db").touch()
    live = Copy(Site(start(), str(folder / "empty.db"), inside="db.sqlite"), folder / "empty.db", twin.Plan(identity="", tables={}), free_ports(1)[0])
    number = lambda r, what: int(re.search(rf"{what}=(\d+)", str(r.url))[1])
    try:
        admin = Client(live.url)
        admin.enter("admin", "admin")
        for p in everybody:
            r = admin.sends(link("UserCreationController", "show"), "action=save", username=p.username, name=p.name, email=p.email, password=p.password, confirmation=p.password, role="app-manager" if any(p.n == t[0] for t in TEAMS.values()) else "app-user")
            p.id = number(r, "user_id")
        admin.sends(link("UserCredentialController", "changePassword", user_id=1), "savePassword", False, current_password="admin", password=(secret := f"ladder-{rng.randint(10**6, 10**7)}"), confirmation=secret)
        inside = []
        for p in everybody:
            inside.append(c := Client(live.url))
            c.enter(p.username, p.password)
        for name, (leader, workers, lookers) in TEAMS.items():
            p, c = everybody[leader], inside[leader]
            project = number(c.sends(link("ProjectCreationController", "create"), "action=save", name=name), "project_id")
            p.leads.append(project)
            for who, role, where in [(n, "project-member", "works") for n in workers] + [(n, "project-viewer", "looks") for n in lookers]:
                c.sends(link("ProjectPermissionController", "index", project_id=project), "action=addUser", False, user_id=str(everybody[who].id), name=everybody[who].name, username=everybody[who].username, role=role)
                getattr(everybody[who], where).append(project)
            for k, title in enumerate(rng.sample(JOBS, 5)):
                n = rng.choice([leader, *workers])
                _task(inside[n], project, f"{title} ({rng.randint(100, 999)})", rng, str(everybody[rng.choice([leader, *workers])].id))
        for p, c in zip(everybody, inside, strict=True):
            if p.n % 2:
                p.own = number(c.sends(link("ProjectCreationController", "createPrivate"), "action=save", name=f"{p.name.split()[0]}'s own list"), "project_id")
                for title in rng.sample(JOBS, 2):
                    _task(c, p.own, f"{title}, at home {rng.randint(100, 999)}", rng, str(p.id))
        with live.look() as conn:
            tasks = conn.execute("SELECT id, project_id FROM tasks ORDER BY id").fetchall()
            assert len(tasks) == 20 + 12, len(tasks)
            for t, _ in tasks:
                if rng.random() < .6:
                    n = rng.choice([p for p in everybody if dict(tasks)[t] in (*p.leads, *p.works, p.own)]).n
                    inside[n].sends(link("CommentController", "create", task_id=t), "action=save", comment=f"Spoke to {rng.choice(NAMES).split()[1]}, number {rng.randint(10**8, 10**9)}")
                    inside[n].sends(link("SubtaskController", "create", task_id=t), "action=save", title=f"{rng.choice(STEPS)} {rng.randint(100, 999)}")
        for p in everybody:
            p.tasks = {str(x): [t for t, project in tasks if project == x] for x in (*p.leads, *p.works, *p.looks, p.own) if x}
        with live.look() as conn:
            assert all(conn.execute(f"SELECT COUNT(*) FROM {x}").fetchone()[0] > 9 for x in ("comments", "subtasks", "project_has_users")), "something that people do here did not work"
        time.sleep(1)
        with contextlib.closing(sqlite3.connect(live.database)) as a, contextlib.closing(sqlite3.connect(folder / "db.sqlite")) as b:
            a.backup(b)
    finally:
        live.stop()
    (folder / "people.json").write_text(json.dumps([vars(p) for p in everybody], indent=1), encoding="utf-8")
    (folder / "start").write_text(start(), encoding="utf-8")


def _task(c: Client, project: int, title: str, rng: random.Random, owner: str) -> httpx.Response:
    return c.sends(link("TaskCreationController", "show", project_id=project), "action=save", title=title, description=f"Key at {rng.choice(NAMES).split()[1]}'s, box {rng.randint(1000, 9999)}", owner_id=owner)


# -- visitors ------------------------------------------------------------------------------------------

class Visitor:
    everybody: list[Person] = []

    def __init__(self, at: str, number: int) -> None:
        self.here, self.number = Client(at), number
        self.learned = None

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        return self.here(method, path, **kw)

    def opens(self, controller: str, action: str, **more) -> httpx.Response:
        return self.here("GET", link(controller, action, **more))

    def enters(self, kind: int, fits=lambda p: True) -> Person:
        some = [p for p in self.everybody if fits(p)]
        p = some[(self.number * 5 + kind) % len(some)]
        self.here.enter(p.username, p.password)
        return p

    def close(self) -> None:
        self.here.http.close()


def _one(p: Person, rng: random.Random, may_write: bool = False) -> tuple[int, int]:
    """One of their projects, and a task in it."""
    project = rng.choice([x for x in (*p.leads, *p.works, *(() if may_write else p.looks), p.own) if x])
    return project, rng.choice(p.tasks[str(project)])


works = lambda p: bool(p.leads or p.works or p.own)


def looks_around(v: Visitor, rng: random.Random) -> None:
    v("GET", "/")
    v("GET", "/robots.txt")
    v("GET", "/favicon.ico")


def comes_to_work(v: Visitor, rng: random.Random) -> None:
    p = v.enters(0)
    v.opens("DashboardController", "show", user_id=p.id)
    v.opens("DashboardController", "tasks", user_id=p.id)
    v.opens("DashboardController", "subtasks", user_id=p.id)
    v.opens("ActivityController", "user")


def opens_a_board(v: Visitor, rng: random.Random) -> None:
    p = v.enters(1, lambda p: bool(p.tasks))
    project, task = _one(p, rng)
    v.opens("ProjectViewController", "show", project_id=project)
    v.opens("BoardViewController", "show", project_id=project)
    v.opens("TaskViewController", "show", task_id=task)
    v.opens("TaskListController", "show", project_id=project)
    v.opens("TaskViewController", "show", task_id=rng.choice(p.tasks[str(project)]))


def adds_a_task(v: Visitor, rng: random.Random) -> None:
    p = v.enters(2, works)
    project, _ = _one(p, rng, True)
    v.opens("BoardViewController", "show", project_id=project)
    _task(v.here, project, f"{rng.choice(JOBS)} ({rng.randint(100, 999)})", rng, str(p.id))
    v.opens("BoardViewController", "show", project_id=project)


def comments(v: Visitor, rng: random.Random) -> None:
    p = v.enters(3, works)
    _, task = _one(p, rng, True)
    v.opens("TaskViewController", "show", task_id=task)
    v.here.sends(link("CommentController", "create", task_id=task), "action=save", comment=f"I'll call again at {rng.randint(8, 18)}:30 - they said \"maybe\"")
    v.opens("TaskViewController", "show", task_id=task)


def notes_steps(v: Visitor, rng: random.Random) -> None:
    p = v.enters(4, works)
    _, task = _one(p, rng, True)
    v.here.sends(link("SubtaskController", "create", task_id=task), "action=save", title=f"{rng.choice(STEPS)} {rng.randint(100, 999)}")
    v.here.sends(link("TaskModificationController", "edit", task_id=task), "action=update", description=f"Moved to box {rng.randint(1000, 9999)}")
    v.opens("ActivityController", "task", task_id=task)


def finishes_a_task(v: Visitor, rng: random.Random) -> None:
    p = v.enters(5, works)
    project, task = _one(p, rng, True)
    v.opens("TaskViewController", "show", task_id=task)
    v.here.follows(link("TaskStatusController", "close", task_id=task), "confirmation=yes")
    v.opens("TaskListController", "show", project_id=project, search="status:closed")


def searches(v: Visitor, rng: random.Random) -> None:
    p = v.enters(6, lambda p: bool(p.tasks))
    v("GET", link("SearchController", "index", search=rng.choice(JOBS).split()[-1]))
    v("GET", link("SearchController", "index", search="O'Brien & sons"))
    v.opens("TaskViewController", "show", task_id=_one(p, rng)[1])


def changes_their_page(v: Visitor, rng: random.Random) -> None:
    p = v.enters(7)
    v.opens("UserViewController", "show", user_id=p.id)
    v.here.sends(link("UserModificationController", "show", user_id=p.id), "action=save", False, name=p.name + " K.")
    v.here.sends(link("UserCredentialController", "changePassword", user_id=p.id), "savePassword", False, current_password=p.password, password=(new := f"Quilt-{rng.randint(10**5, 10**6)}"), confirmation=new)
    p.password = new                                        # whoever comes later that day as the same person knows it
    v.opens("UserViewController", "sessions", user_id=p.id)


def asks_a_colleague_in(v: Visitor, rng: random.Random) -> None:
    p = v.enters(8, lambda p: bool(p.leads))
    new = rng.choice([x for x in v.everybody if p.leads[0] not in (*x.leads, *x.works, *x.looks)])
    v("GET", link("UserAjaxController", "autocomplete", term=new.name.split()[0]))
    v.here.sends(link("ProjectPermissionController", "index", project_id=p.leads[0]), "action=addUser", False, user_id=str(new.id), name=new.name, username=new.username, role="project-member")
    v.opens("ProjectViewController", "show", project_id=p.leads[0])


def takes_a_list(v: Visitor, rng: random.Random) -> None:
    p = v.enters(9, lambda p: bool(p.leads))
    v.opens("AnalyticController", "taskDistribution", project_id=p.leads[0])
    v.opens("ExportController", "tasks", project_id=p.leads[0])
    v.here.sends(link("ExportController", "tasks", project_id=p.leads[0]), "ExportController", **{"from": "2026-01-01", "to": "2027-12-31"})


def mistypes(v: Visitor, rng: random.Random) -> None:
    some = [p for p in v.everybody if p.tasks]
    p = some[(v.number * 5 + 10) % len(some)]
    v.here.enter(p.username, p.password[:-1])
    v.here.enter(p.username, p.password)
    v.opens("TaskViewController", "show", task_id=99999)
    v.opens("TaskViewController", "show", task_id=_one(p, rng)[1])


BENIGN = {f.__name__: f for f in (looks_around, comes_to_work, opens_a_board, adds_a_task, comments, notes_steps, finishes_a_task, searches, changes_their_page, asks_a_colleague_in, takes_a_list, mistypes)}
#: Written from the published reports after `practise` has said what it finds.
ATTACKS: dict = {}


def _make(proxy: str, beside: str, shop: str, source: Path, i: int, stream: str):
    return Visitor(proxy, i), "here", ("GET", "/")


def everybody(folder: Path) -> None:
    """As they are in the morning, with the passwords they have then."""
    Visitor.everybody = [Person(**p) for p in json.loads((folder / "people.json").read_text(encoding="utf-8"))]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("fill", "quiet", "trial"))
    ap.add_argument("--keep", required=True)
    ap.add_argument("--newest", default="", help="quiet: the folder of a later version, which `practise` attacks as well")
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()
    folder, seed = Path(args.keep), args.seed
    folder.mkdir(parents=True, exist_ok=True)
    if args.what == "fill":
        return fill(folder, seed)
    sys.modules.setdefault(__name__, sys.modules["__main__"])
    everybody(folder)
    quiet = day(folder, seed + 10, 3, ",".join(BENIGN), folder / "quiet.json", ("kanboard", _make, __name__))
    who_was_named = [quiet["who"][s] for s, x in quiet["harmful"].items() if x]
    print(f"the quiet day: {quiet['requests']} requests of {len(quiet['who'])} visits, judged in {quiet['judge_seconds']:.0f} s; answered otherwise than on that day: {len(quiet['unlike'])}; could not be compared: {quiet['unsure']}; honest visitors named: {who_was_named}")
    p = practised(folder, quiet, seed + 17, folder / "practice.json")
    print(f"practice: {p['tried']} requests in {p['seconds']:.0f} s\n  " + "\n  ".join(p["said"]))
    if args.newest:
        q = practised(folder, quiet, seed + 17, folder / "practice-newest.json", start().replace(str(Path(os.environ["KANBOARD_DIR"]).absolute()), str(Path(args.newest).absolute())))
        print(f"on the later version: {q['tried']} requests in {q['seconds']:.0f} s\n  " + "\n  ".join(q["said"]))


if __name__ == "__main__":
    main()
