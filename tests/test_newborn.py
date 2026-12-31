"""New rows that every copy gives an identifier of its own (adf/proxy/newborn.py), on the site of tests/teams_app.py."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import sys
import uuid
from pathlib import Path

import httpx
import pytest

from adf.decoy import twin
from adf.protect.learn import Learner, make_twin
from adf.protect.serve import protected
from adf.protect.site import Copy, Site, free_ports
from adf.proxy.newborn import Newborn
from tests import teams_app
from tests.teams_app import person, task

API = "/api/v1"
A, B, C, D = (str(uuid.UUID(int=n + 2**100, version=4)) for n in range(4))


@pytest.fixture(scope="module")
def there(tmp_path_factory):
    site = Site(f"{sys.executable} -B {Path(teams_app.__file__)} {{port}} {{database}}", str(teams_app.fill(tmp_path_factory.mktemp("newborn") / "teams.db")))
    return site, Learner(site, seed=6, say=lambda *_: None).learn()


@pytest.fixture
def born(there):
    kept: list = []
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        out = Newborn(Path(there[0].database), twin.read_plan(conn, overrides=there[1].overrides), kept.extend)
    out.kept = kept
    return out


# -- which is which --

def test_what_was_there_before_and_what_is_a_secret_is_never_exchanged(born):
    old = task("harbour", 1)
    assert born.needed
    assert born.note("view", {"id": A, "task": old}, {"id": B, "task": old}) == 1
    assert born.for_visitor("view", f"/tasks/{A}?of={old}") == f"/tasks/{B}?of={old}" and born.for_copy("view", f"/tasks/{B}") == f"/tasks/{A}"
    assert born.for_copy("decoy", B) == B, "each copy has drawn its own"
    assert not born.note("view", {"id": old}, {"id": C}) and not born.note("view", {"id": C}, {"id": old}), "a row that was there is itself"
    assert not born.note("view", {"id": A}, {"id": C}) and not born.note("view", {"id": C}, {"id": B}), "once is for good"
    for name in ("token", "api_key", "sessionId", "resetCode", "passwordHash"):
        assert not born.note("view", {name: C}, {name: D}), name
    assert born.kept == [("view", B, A)]


def test_rows_of_a_list_are_told_apart_or_left_alone(born):
    old, other = task("harbour", 1), task("harbour", 2)
    assert not born.note("view", [{"id": A, "title": "x"}, {"id": C, "title": "y"}], [{"id": B, "title": "p"}, {"id": D, "title": "q"}]), "two new ones, and nothing says which is which"
    assert born.note("view", [{"id": old}, {"id": A, "title": "x"}, {"id": other}], [{"id": other}, {"id": old}, {"id": B, "title": "p"}]) == 1, "only one is new, wherever it stands"
    assert born.note("view", [{"id": C, "title": "Attic", "at": "10:00"}], [{"id": D, "title": "Attic", "at": "10:01"}]) == 1
    assert born.for_visitor("view", f"{A} {C}") == f"{B} {D}"


def test_two_new_rows_are_told_apart_by_what_they_say(born):
    assert born.note("view", [{"id": A, "title": "Attic"}, {"id": C, "title": "Cellar"}], [{"id": B, "title": "Cellar"}, {"id": D, "title": "Attic"}]) == 2
    assert born.for_visitor("view", f"{A} {C}") == f"{D} {B}"


def test_the_application_is_asked_in_tame_words_only(born):
    assert born.may_ask("/api/v1/tasks", "page=1&sort=-title") and born.may_ask(f"/api/v1/tasks/{A}", "")
    for path, query in (("/tasks/1'--", ""), ("/tasks/../../etc", ""), ("/tasks", "q=1+OR+1"), ("/tasks", "q[$ne]=1"), ("/tasks/%27", ""), ("/tasks", "q=%27")):
        assert not born.may_ask(path, query), (path, query)


def test_a_counting_application_is_left_alone(tmp_path):
    with contextlib.closing(sqlite3.connect(tmp_path / "a.db")) as conn:
        conn.executescript("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT); INSERT INTO users VALUES (1, 'a@b.test', 'x'), (2, 'c@d.test', 'y');")
        assert not Newborn(tmp_path / "a.db", twin.read_plan(conn), lambda rows: None).needed


# -- in front of the site --

class Visitor:
    def __init__(self, at: str) -> None:
        self.http = httpx.Client(base_url=at, trust_env=False, timeout=30)

    def __call__(self, method: str, path: str, **kw) -> httpx.Response:
        return self.http.request(method, API + path, **kw)

    def enter(self, email: str, password: str) -> int:
        self.http.headers.pop("authorization", None)
        r = self("POST", "/session/login", json={"email": email, "password": password})
        if r.status_code == 200:
            self.http.headers["authorization"] = f"Bearer {r.json()['token']}"
        return r.status_code


@contextlib.contextmanager
def _served(there, folder: Path, how: str):
    site, learnt = there
    site.snapshot(folder / "s.sqlite")
    plan, _ = make_twin(folder / "s.sqlite", folder / "twin", 77, learnt.kinds())
    real = Copy(site, folder / "s.sqlite", plan, free_ports(1)[0])
    try:
        with protected(site, learnt.finish(), folder / "twin", plan, real=real.url, live=str(real.database), logs=folder, try_changes=how) as at:
            yield at, real
    finally:
        real.stop()


def _rows(real: Copy, sql: str, *values) -> list[tuple]:
    with contextlib.closing(sqlite3.connect(real.database)) as conn:
        return conn.execute(sql, values).fetchall()


@pytest.mark.parametrize("how", ["", "hold"])
def test_a_new_thing_can_be_used(there, tmp_path, how):
    with _served(there, tmp_path, how) as (at, real):
        a, b, stranger = Visitor(at), Visitor(at), Visitor(at)
        assert a.enter(person(0)["email"], person(0)["password"]) == 200 == b.enter(person(1)["email"], person(1)["password"]) == stranger.enter(person(3)["email"], person(3)["password"])
        new = a("POST", "/tasks", json={"title": "Mend the fence at the weir", "note": "ask Greta"}).json()["id"]
        assert _rows(real, "SELECT title FROM tasks WHERE id = ?", new) == [("Mend the fence at the weir",)], "it is the application's own, and a link to it stays right"
        assert a("GET", f"/tasks/{new}").json()["title"] == "Mend the fence at the weir"
        assert a("PUT", f"/tasks/{new}", json={"title": "Mend the gate at the weir"}).status_code == 200 == a("POST", f"/tasks/{new}/remarks", json={"words": "Done by noon"}).status_code
        assert _rows(real, "SELECT title FROM tasks WHERE id = ?", new) == [("Mend the gate at the weir",)] and _rows(real, "SELECT words FROM remarks WHERE task_id = ?", new) == [("Done by noon",)]
        assert new in [t["id"] for t in b("GET", "/tasks").json()], "somebody else of the team, at another computer"
        seen = stranger("GET", f"/tasks/{new}")                     # the application lets anybody read it, and own view invents it
        assert "weir" not in seen.text and "Greta" not in seen.text


@pytest.mark.parametrize("how", ["", "hold"])
def test_what_comes_with_a_new_account_is_found_out_by_reading(there, tmp_path, how):
    """Nobody is told the number of the first task of a new team. It stands in the list, where the twin has its own."""
    with _served(there, tmp_path, how) as (at, real):
        v = Visitor(at)
        assert v("POST", "/people/new", json={"email": "ines@mail.test", "password": "Gravel-90125"}).status_code == 204 and v.enter("ines@mail.test", "Gravel-90125") == 200
        [first] = v("GET", "/tasks").json()
        assert _rows(real, "SELECT title FROM tasks WHERE id = ?", first["id"]) == [("Look around",)]
        assert v("PUT", f"/tasks/{first['id']}", json={"title": "Seen it all"}).status_code == 200 and _rows(real, "SELECT title FROM tasks WHERE id = ?", first["id"]) == [("Seen it all",)]


def test_a_guest_joins_with_the_code_they_were_given(there, tmp_path):
    with _served(there, tmp_path, "hold") as (at, real):
        host, guest = Visitor(at), Visitor(at)
        host.enter(person(5)["email"], person(5)["password"])
        code = host("POST", "/invitations").json()["code"]
        assert guest("POST", "/people/new", json={"email": "ines@mail.test", "password": "Gravel-90125", "code": code}).status_code == 204
        assert guest.enter("ines@mail.test", "Gravel-90125") == 200 and guest("GET", f"/tasks/{task('lantern', 1)}").json()["title"] == "Paint door lantern 101", "they belong to it now, and see it as it is"
        assert len(_rows(real, "SELECT 1 FROM people_teams t JOIN people p ON p.id = t.person_id WHERE p.email = 'ines@mail.test'")) == 1
        assert not any("contained" in (json.loads(x)["run"].get("notes") or "") for f in tmp_path.glob("proxy*.jsonl") for x in f.read_text(encoding="utf-8").splitlines())


def test_without_the_copy_on_which_changes_are_tried_nobody_is_told_a_code(there, tmp_path):
    """Nothing says then whether the code is this visitor's or, by a hole, somebody else's. The guest is refused, and nothing has leaked."""
    with _served(there, tmp_path, "") as (at, real):
        host, guest = Visitor(at), Visitor(at)
        host.enter(person(5)["email"], person(5)["password"])
        code = host("POST", "/invitations").json()["code"]
        assert guest("POST", "/people/new", json={"email": "ines@mail.test", "password": "Gravel-90125", "code": code}).status_code == 500 and not _rows(real, "SELECT 1 FROM people WHERE email = 'ines@mail.test'")


def test_who_signs_out_is_not_the_one_who_joins_after_them(there, tmp_path):
    """At the same browser, with the same cookie of ours: the new name and password were given to the one before."""
    with _served(there, tmp_path, "hold") as (at, _):
        v = Visitor(at)
        v.enter(person(0)["email"], person(0)["password"])
        del v.http.headers["authorization"]
        assert v("POST", "/people/new", json={"email": "ines@mail.test", "password": "Gravel-90125"}).status_code == 204 and v.enter("ines@mail.test", "Gravel-90125") == 200
        assert v("GET", "/me").json()["email"] == "ines@mail.test" and [t["title"] for t in v("GET", "/tasks").json()] == ["Look around"]
