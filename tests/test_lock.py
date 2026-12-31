"""A hole that practice has found is closed in front of the site (adf/protect/lock.py, adf/proxy/locks.py)."""

from __future__ import annotations

import base64
import contextlib
import json
import sqlite3
import sys
import time
import urllib.parse
import uuid
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from adf.decoy import twin
from adf.protect import practise
from adf.protect.breach import Sent
from adf.protect.learn import Learner
from adf.protect.lock import Locksmith, keep_locks
from adf.protect.serve import behind_locks
from adf.protect.site import Copy, Site, free_ports
from adf.proxy.locks import Lock, Locks, Whose, apply, fits, load, me_in, save
from tests import teams_app
from tests.teams_app import person, task
from tests.test_newborn import Visitor

API, JSON = "/api/v1", "application/json"


@pytest.fixture(scope="module")
def there(tmp_path_factory):
    site = Site(f"{sys.executable} -B {Path(teams_app.__file__)} {{port}} {{database}}", str(teams_app.fill(tmp_path_factory.mktemp("lock") / "teams.db")))
    return site, Learner(site, seed=8, say=lambda *_: None).learn()


@pytest.fixture
def whose(there):
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        yield Whose(conn, twin.read_plan(conn, overrides=there[1].overrides))


# -- whose is it --

def test_whose_a_thing_is_is_followed_over_the_tables(whose):
    mine, mate, stranger = (person(n)["id"] for n in (0, 1, 3))
    theirs = lambda who, value=task("harbour", 1), table="tasks", column="id": whose.somebody_elses(table, column, value, who)
    assert not theirs(mine) and not theirs(mate) and theirs(stranger) and theirs(None)
    assert theirs(stranger, task("harbour", 1).upper()) and theirs(stranger, f" {task('harbour', 1)} "), "the application takes it for the same"
    assert not theirs(stranger, str(uuid.uuid4())) and not theirs(stranger, "' OR 1=1 --"), "what is not there is nobody's"
    assert theirs(stranger, mine, "people") and not theirs(mate, mine, "people"), "somebody of the same team"
    (said,) = whose.db.execute("SELECT id FROM remarks WHERE task_id = ? LIMIT 1", (task("harbour", 1),)).fetchone()
    assert theirs(stranger, said, "remarks") and not theirs(mate, said, "remarks")


def test_whoever_runs_the_site_is_not_in_the_way(there):
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        plan = twin.read_plan(conn, overrides=there[1].overrides)
        conn.execute("UPDATE people SET role = 'admin' WHERE id = ?", (person(3)["id"],))
        assert not Whose(conn, plan).somebody_elses("tasks", "id", task("harbour", 1), person(3)["id"])
        assert Whose(conn, plan).somebody_elses("tasks", "id", task("harbour", 1), person(5)["id"]) and not Whose(conn, plan, staff="owner").somebody_elses("tasks", "id", task("harbour", 1), person(5)["id"])
        conn.rollback()


def test_numbers_are_written_in_many_ways(tmp_path):
    with contextlib.closing(sqlite3.connect(tmp_path / "a.db")) as conn:
        conn.executescript("""CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT); CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), body TEXT);
            INSERT INTO users VALUES (1, 'a@b.test', 'x'), (2, 'c@d.test', 'y'); INSERT INTO notes VALUES (7, 1, 'one'), (8, 2, 'two');""")
        whose = Whose(conn, twin.read_plan(conn))
        assert all(whose.somebody_elses("notes", "id", x, "2") for x in (7, "7", "07", " 7", "7.0", "+7")) and not whose.somebody_elses("notes", "id", 8, "2")
        assert whose.somebody_elses("notes", "id", "7 apples", "2") and not whose.reads_a_number("7 apples") and whose.reads_a_number("7 ")
        assert whose.has_beside_it("notes", "07", {"one", "7"}) and not whose.has_beside_it("notes", "8", {"one"}) and not whose.has_beside_it("users", "7", {"one"})
        assert not whose.somebody_elses("notes", "id", "7f2a4c11-0b7e-4c1d-9a53-1f6f0a9b2c3d", "2"), "an identifier that begins with 7 is not number 7"
        for value in (7, "7"):
            other = whose.nobodys("notes", "id", value)
            assert type(other) is type(value) and whose.row("notes", "id", other) is None


def test_an_identifier_is_written_in_many_ways_too(whose):
    it, stranger = task("harbour", 1), person(3)["id"]
    for x in (it.replace("-", ""), "{" + it + "}", "urn:uuid:" + it, it.upper(), it + ".json", it + ";v=1", it + "\0", it + "\t"):
        assert whose.somebody_elses("tasks", "id", x, stranger), x
        assert whose.row("tasks", "id", whose.nobodys("tasks", "id", x)) is None


# -- the request that is asked instead --

def test_an_address_is_the_same_for_the_application_and_for_a_lock():
    assert all(fits("/rest/basket/*", x) for x in ("/rest/basket/7", "/rest/basket/7/", "//rest//basket/7", "/REST/Basket/7", "/rest/b%61sket/7"))
    assert not fits("/rest/basket/*", "/rest/basket") and not fits("/rest/basket/*", "/rest/basket/7/items") and fits("/A b/*", "/a%20b/x") is False, "a route is kept in small letters"


def test_only_what_is_somebody_elses_is_changed(whose):
    locks = [Lock("PUT", f"{API}/tasks/*", "path", "4", "tasks", "id"), Lock("PUT", f"{API}/tasks/*", "json", "*.of", "tasks", "id")]
    ask = lambda n, path, body: apply(locks, whose, "PUT", f"{API}/tasks/{path}", "a=1", json.dumps(body).encode(), JSON, n if n is None else person(n)["id"])
    assert ask(0, task("harbour", 1), {"title": "x"}) == (None, ""), "one's own goes through letter by letter"
    held, remark = ask(3, task("harbour", 1), {"title": "x"})
    assert task("harbour", 1) not in held.path and held.query == "a=1" and json.loads(held.body) == {"title": "x"} and remark.startswith("locked: PUT /api/v1/tasks/*")
    assert held.back(f"no task {held.path.rpartition('/')[2]}") == f"no task {task('harbour', 1)}", "the visitor reads what they asked for"
    held, _ = ask(3, task("orchard", 1), [{"of": task("orchard", 0)}, {"of": task("granite", 0)}])
    said = json.loads(held.body)
    assert held.path.endswith(task("orchard", 1)) and said[0]["of"] == task("orchard", 0) and said[1]["of"] != task("granite", 0)
    assert ask(None, task("harbour", 1), {}) == (None, ""), "a hole for those who are signed in: the application itself sends the others away"


def test_a_session_nobody_knows_is_a_stranger_where_strangers_come_in(there, tmp_path):
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        plan = twin.read_plan(conn, overrides=there[1].overrides)
    ask = lambda method="GET": Locks(str(tmp_path / "locks.json"), there[0].database, plan).instead(method, f"{API}/tasks/{task('harbour', 1)}", "", b"", "", ["made-up-token-of-somebody"], [])
    save([Lock("GET", f"{API}/tasks/*", "path", "4", "tasks", "id")], tmp_path / "locks.json")
    assert ask() == (None, "a lock was passed: nobody knows whose session this is")
    save([Lock("GET", f"{API}/tasks/*", "path", "4", "tasks", "id", guest=True)], tmp_path / "locks.json")
    assert ask()[0] is not None, "or a word in a header would open it"
    assert ask("HEAD")[0] is not None, "its answer says how long the page is"


@pytest.mark.parametrize("sent, kind", [
    (b'{"of": "%s"}', JSON), (b"of=%s", "application/x-www-form-urlencoded"), (b'{"Of": ["%s"]}', JSON), (b'{"of": "%s"}', "text/plain"), (b' \n{"of": "%s"}', ""),
    ('{"of": "%s"}'.encode("utf-16"), JSON), ('{"of": "%s"}'.encode("utf-8-sig"), JSON)])
def test_a_body_is_read_in_every_way_an_application_might(whose, sent, kind):
    """What one of them takes for a task of harbour must be one for the lock as well."""
    lock, it = Lock("POST", "/remarks", "json", "of", "tasks", "id"), task("harbour", 1)
    coded = "utf-16" if sent[:2] == b"\xff\xfe" else "utf-8"
    body = sent.decode(coded).replace("%s", it).encode(coded)
    held, _ = apply([lock], whose, "POST", "/remarks", "", body, kind, person(3)["id"])
    assert it not in held.body.decode(coded) and len(held.said) == 1
    assert apply([lock], whose, "POST", "/remarks", "", body, kind, person(0)["id"]) == (None, "")


def test_what_cannot_be_read_or_says_two_things_does_not_pass(whose):
    lock, mine, theirs = Lock("POST", "/remarks", "json", "of", "tasks", "id"), task("orchard", 1), task("harbour", 1)
    ask = lambda body, kind=JSON: apply([lock], whose, "POST", "/remarks", "", body.encode(), kind, person(3)["id"])[0]
    for twice in (f'{{"of": "{theirs}", "of": "{mine}"}}', f'{{"of": "{mine}", "of": "{theirs}"}}'):
        assert theirs not in ask(twice).body.decode() and list(json.loads(ask(twice).body)) == ["of"], "some take the first of two and some the last"
    assert ask(f'{{"of": "{theirs}"').body == b"" and ask("[" * 5000).body == b""
    form = '--x\r\nContent-Disposition: form-data; name="of"\r\n\r\n%s\r\n--x--\r\n'
    assert ask(form % theirs, "multipart/form-data; boundary=x").body == b"" and ask(form % mine, "multipart/form-data; boundary=x") is None
    assert ask("") is None


# -- holes that have no owner --

def _through(lock, method="GET", path="/users/x", query="", body="", kind="", person=None):
    """What is asked instead, in a site where nothing belongs to anybody."""
    class Nobody:
        runs_the_site = staticmethod(lambda who: who == "boss")
        somebody_elses = staticmethod(lambda *_: False)
    return apply([lock], Nobody(), method, path, query, body.encode(), kind, person)[0]


def test_a_command_becomes_text_and_a_name_stays_readable():
    lock = Lock("GET", "/users/*", "path", "2", "", "", kind="text", guest=True)
    held = _through(lock, path="/users/zq%27%20UNION%20SELECT%201--")
    assert "%27" not in held.path and "'" not in held.path and "UNION" in held.path
    assert _through(lock, path="/users/amara.okafor") is None, "letter by letter as it came"
    assert "\u2019Brien" in urllib.parse.unquote(_through(lock, path="/users/O'Brien").path)
    assert _through(lock, path="/users/zq%27--", person="boss") is not None, "whoever runs the site does not mean a command either"


@pytest.mark.parametrize("typed, sent", [("7 OR 1=1", "7"), ("(SELECT 1)", "0"), (" 12;DROP TABLE a", "12")])
def test_where_a_number_belongs_only_a_number_arrives(typed, sent):
    lock = Lock("GET", "/items", "query", "id", "", "", kind="digits", guest=True)
    assert urllib.parse.parse_qs(_through(lock, path="/items", query=urllib.parse.urlencode({"id": typed})).query)["id"] == [sent]
    assert all(_through(lock, path="/items", query=f"id={x}") is None for x in ("7", "-3", "2.5", ""))


def test_a_field_nobody_sends_does_not_arrive():
    lock = Lock("POST", "/register", "json", "admin", "", "", kind="field", guest=True)
    ask = lambda body, kind=JSON, who=None: _through(lock, "POST", "/register", "", body, kind, who)
    assert json.loads(ask('{"username": "a", "admin": true}').body) == {"username": "a"}
    assert ask("username=a&admin=1&admin=2", "application/x-www-form-urlencoded").body == b"username=a", "sent as a form, and twice"
    for body in ('{"username": "a", "Admin": true}', '{"username": "a", "admin": {}}', '{"username": "a", "admin": [true]}', '{"username": "a", "admin": null}'):
        assert json.loads(ask(body).body) == {"username": "a"}
    assert ask('{"username": "admin"}') is None and ask('{"username": "a", "admin": true}', who="boss") is None


def test_a_page_is_not_there_and_another_only_after_signing_in():
    page, signed = (Lock("GET", "/users/_debug", "", "", "", "", kind=k, guest=True) for k in ("page", "signed"))
    held = _through(page, path="/users/_debug", query="all=1")
    assert held.path.startswith("/users/_debug-") and not held.query and held.back(f"no {held.path.rpartition('/')[2]} here") == "no _debug here"
    assert _through(page, path="/users/_debug", person="somebody") is not None and _through(page, path="/users/_debug", person="boss") is None
    assert _through(signed, path="/users/_debug") is not None and _through(signed, path="/users/_debug", person="somebody") is None


def test_a_page_is_shut_also_if_something_in_the_question_is_somebody_elses(whose):
    """Juice Shop, development run of 2026-12-31: the number was changed, the page was called shut, and it was open."""
    mine, stranger = person(0)["id"], person(3)["id"]
    some = [Lock("GET", "/people", "query", "who", "people", "id"), Lock("GET", "/people", "", "", "", "", kind="page", guest=True)]
    held, remark = apply(some, whose, "GET", "/people", f"who={mine}", b"", "", stranger)
    assert held.path.startswith("/people-") and not held.query and remark.count("GET /people") == 2


# -- tokens that nobody was given --

def _token(signature: str = "c2lnbmVk", **claims) -> str:
    part = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.{signature}"


def test_a_signed_token_that_the_site_gave_to_nobody_arrives_broken(there, tmp_path):
    """On VAmPI the key is the word `random`, and whoever knows it was anybody they liked (development run, 2026-12-31)."""
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        plan = twin.read_plan(conn, overrides=there[1].overrides)
    save([], tmp_path / "locks.json")
    locks, now = Locks(str(tmp_path / "locks.json"), there[0].database, plan), int(time.time())
    mine, before, forged = _token(sub="me", iat=now + 60, exp=now + 3660), _token(sub="you", iat=now - 600, exp=now + 3000), _token(sub="you", iat=now + 61, exp=now + 3661)
    assert not locks.never_given([mine]) and not locks.never_given([forged]), "nothing is known yet about the tokens of this site"
    locks.gives(httpx.Response(200, json={"auth": {"token": mine}}))
    assert not locks.never_given([mine]) and locks.never_given([forged]) and not locks.never_given(["no-signed-token-at-all"])
    assert not locks.never_given([before]), "signed in before the proxy came"
    assert locks.never_given([_token(sub="you", iat=now - 90_000, exp=now + 90_000)]), "older than any token of this site can be"
    assert locks.never_given([_token(sub="you", exp=now + 3000)]) and locks.never_given([_token("", sub="you", iat=now + 61)]), "tokens of this site say when they were made"
    sent = locks.broken({"authorization": f"Bearer {forged}", "cookie": f"a=1; token={forged}", "accept": "x"})
    assert forged not in str(sent) and sent["authorization"].startswith("Bearer ") and sent["cookie"].startswith("a=1; token=") and sent["accept"] == "x"
    again = Locks(str(tmp_path / "locks.json"), there[0].database, plan)
    assert not again.never_given([mine]) and again.never_given([forged]), "also after a restart"
    locks.gives(httpx.Response(200, headers=[("set-cookie", f"token={forged}; Path=/")]))
    assert not locks.never_given([forged])


# -- from an honest day to a closed site --

def _day() -> list[Sent]:
    write = lambda who, method, path, **body: Sent(who, method, API + path, body=json.dumps(body), kind=JSON, signed=True, status=200)
    signs = lambda who, n: Sent(who, "POST", f"{API}/session/login", body=json.dumps({"email": person(n)["email"], "password": "[REDACTED]"}), kind=JSON, status=200)
    return [signs("a", 1), Sent("a", "GET", f"{API}/tasks", signed=True, status=200), Sent("a", "GET", f"{API}/tasks/{task('harbour', 1)}", signed=True, status=200),
            write("a", "PUT", f"/tasks/{task('harbour', 1)}", title="Paint it blue"), write("a", "POST", f"/tasks/{task('harbour', 1)}/remarks", words="which blue?")]


@pytest.fixture(scope="module")
def locked(there, tmp_path_factory):
    before, practise.MOST, practise.AGAIN = (practise.MOST, practise.AGAIN), 60, 10
    try:
        folder = tmp_path_factory.mktemp("locks")
        smith = Locksmith(*there, _day(), folder / "practice", seed=9, say=lambda *_: None)
        fit = smith.fit
        smith.fit = lambda found: fit(smith.__dict__.setdefault("found", found))
        smith.make_locks()
        return folder, keep_locks(smith, folder), smith
    finally:
        practise.MOST, practise.AGAIN = before


def test_every_hole_with_an_owner_gets_a_lock(locked):
    folder, out, _ = locked
    assert {(x.method, x.route, x.table) for x in out.locks} >= {("GET", f"{API}/tasks/*", "tasks"), ("PUT", f"{API}/tasks/*", "tasks"), ("POST", f"{API}/tasks/*/remarks", "tasks")}, out.lines()
    assert not out.open and not out.in_the_way and out.honest == 5 and load(folder / "locks.json") == out.locks, out.lines()
    assert me_in(folder / "locks.json") == {"path": f"{API}/me", "at": ".id", "column": "id"}, "the site itself says who somebody is"
    assert (folder / "locks.json").stat().st_mode & 0o77 == 0


def test_a_lock_for_those_who_have_signed_in_and_for_those_who_have_not_is_kept(there, locked):
    """They were made one lock, and that one was thrown away, while its hole was called closed. Files on memos stayed open (development run, 2026-12-31)."""
    smith = locked[2]
    theirs = [f for f in smith.found if f.steps[-1].method == "GET" and f.steps[-1].signed][:1]
    guest = [replace(f, steps=[replace(f.steps[-1], signed=False)]) for f in theirs]
    with contextlib.closing(sqlite3.connect(smith.people)) as conn:
        out = smith._tried(theirs + guest, [smith._candidates(conn, smith._whose(conn), f) for f in theirs + guest])
    assert [(x.route, x.signed, x.guest) for x in out.locks] == [(f"{API}/tasks/*", True, True)] and len(out.closed) == 1 and not out.open


def test_a_lock_that_honest_people_would_meet_is_not_kept(there, locked):
    """Two tasks of another team were opened that day, and nobody has called it an attack."""
    _, out, smith = locked
    mine, smith.day.reads, before = {x for x in out.locks if x.method == "GET"}, {}, smith.day.reads
    sent, smith.sent = smith.sent, [*smith.sent[:2], Sent("a", "GET", f"{API}/tasks/{task('granite', 1)}", signed=True, status=200), *smith.sent[3:]]
    try:
        kept, met, _ = smith._not_in_the_way(mine)
    finally:
        smith.sent, smith.day.reads = sent, before
    assert not kept and set(met.values()) == {1}


def test_whoever_got_an_error_for_their_apostrophe_does_not_speak_against_a_lock(there, locked):
    """Juice Shop answers a search for "kid's juice" with an error, and with a lock on it no more."""
    smith, day, sent = locked[2], locked[2].day, locked[2].sent
    text = Lock("GET", f"{API}/tasks", "query", "q", "", "", kind="text", guest=True)
    try:
        for status, kept in ((500, [text]), (200, [])):
            smith.sent, smith.day = [Sent("a", "GET", f"{API}/tasks", "q=kid%27s+juice", status=status)], SimpleNamespace(at={"a": [0]}, reads={}, changes={}, accounts={}, logins={}, new={})
            assert smith._not_in_the_way({text})[0] == kept
    finally:
        smith.sent, smith.day = sent, day


def test_a_guest_with_a_cookie_is_an_honest_visitor_too(there):
    """memos gives everybody a cookie. Such guests had been left out as people who joined that day, and a lock was kept that two of them would have met (development run, 2026-12-31)."""
    ask = lambda path, **more: Sent("s", more.pop("method", "GET"), path, status=200, **more)
    smith, given = Locksmith.__new__(Locksmith), {"cookies": {"site": "x"}}
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        smith.plan = twin.read_plan(conn, overrides=there[1].overrides)
    smith.sent = [ask("/"), ask("/people", **given), ask("/"), ask("/join", method="POST", **given), ask("/"), ask("/login", method="POST", **given), ask("/people", **given)]
    smith.day = SimpleNamespace(logins={5: None}, new={3: [(smith.plan.identity, 9)]})
    assert smith._never_said_who([0, 1]) and not smith._never_said_who([2, 3]) and not smith._never_said_who([4, 5]) and not smith._never_said_who([6])


def test_the_site_is_closed_and_nobody_else_notices(there, locked, tmp_path):
    site, learnt = there
    folder, _, smith = locked
    site.snapshot(tmp_path / "s.sqlite")
    real = Copy(site, tmp_path / "s.sqlite", smith.plan, free_ports(1)[0])
    try:
        with behind_locks(learnt.finish(), folder, real=real.url, live=str(real.database), logs=tmp_path) as at:
            theirs, bare, owner = Visitor(at), Visitor(real.url), Visitor(at)
            for v, n in ((theirs, 3), (bare, 3), (owner, 0)):
                assert v.enter(person(n)["email"], person(n)["password"]) == 200
            wanted = task("harbour", 1)
            assert bare("GET", f"/tasks/{wanted}").json()["title"] == "Paint door harbour 101", "the hole"
            assert theirs("GET", f"/tasks/{wanted}").status_code == 404 and "harbour" not in theirs("GET", f"/tasks/{wanted}").text
            theirs("PUT", f"/tasks/{wanted}", json={"title": "Mine now"}), theirs("POST", f"/tasks/{wanted}/remarks", json={"words": "I was here"})
            with contextlib.closing(sqlite3.connect(real.database)) as conn:
                assert not conn.execute("SELECT 1 FROM tasks WHERE title = 'Mine now' UNION ALL SELECT 1 FROM remarks WHERE words = 'I was here'").fetchall()
            for path in (f"/tasks/{wanted}", "/tasks", f"/tasks/{wanted}/remarks", "/me"):
                assert owner("GET", path).json() and owner("GET", path).status_code == 200
            assert theirs("GET", f"/tasks/{task('orchard', 1)}").content == bare("GET", f"/tasks/{task('orchard', 1)}").content
            new = theirs("POST", "/tasks", json={"title": "Of this minute"}).json()["id"]
            assert theirs("GET", f"/tasks/{new}").json()["title"] == "Of this minute" and owner("GET", f"/tasks/{new}").status_code == 404, "a thing that was made after the lock"
        (folder / "signed_in.sqlite").unlink()
        with behind_locks(learnt.finish(), folder, real=real.url, live=str(real.database), logs=tmp_path) as at:
            again, mine = Visitor(at), Visitor(at)
            mine.http.headers["authorization"] = owner.http.headers["authorization"]
            assert mine("GET", f"/tasks/{wanted}").json()["title"] == "Paint door harbour 101"
            again.http.headers["authorization"] = theirs.http.headers["authorization"]
            assert again("GET", f"/tasks/{wanted}").status_code == 404, "nobody has seen this session begin, and the site knows whose it is"
    finally:
        real.stop()
    notes = [json.loads(x)["run"].get("notes") or "" for f in tmp_path.glob("proxy*.jsonl") for x in f.read_text(encoding="utf-8").splitlines()]
    assert sum("locked: " in n for n in notes) == 6 and not any("nobody knows" in n for n in notes)
