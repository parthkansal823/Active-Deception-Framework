"""Things that belong to a team, and random identifiers: is it found out, and does everything that follows know whose they are?"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from adf.decoy import stored_password, twin
from adf.protect.breach import Sent
from adf.protect.judge import Judge
from adf.protect.learn import Learner
from adf.protect.site import Site
from adf.proxy.trial import Touch, Trial
from tests import teams_app
from tests.teams_app import person, task

JSON, API = "application/json", "/api/v1"


@pytest.fixture(scope="module")
def there(tmp_path_factory):
    site = Site(f"{sys.executable} -B {Path(teams_app.__file__)} {{port}} {{database}}", str(teams_app.fill(tmp_path_factory.mktemp("teams") / "teams.db")))
    return site, Learner(site, seed=5, say=lambda *_: None).learn()


def _plan(there, **more) -> twin.Plan:
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        return twin.read_plan(conn, overrides=there[1].overrides | more)


def _in(who: str, n: int) -> Sent:
    return Sent(who, "POST", f"{API}/session/login", body=json.dumps({"email": person(n)["email"], "password": "[REDACTED]"}), kind=JSON, status=200)


def _get(who: str, path: str) -> Sent:
    return Sent(who, "GET", API + path, signed=True, status=200)


def test_the_application_is_asked_whose_things_they_are(there):
    _, learnt = there
    assert learnt.overrides["teams"] == "household" and "topics" not in learnt.overrides, learnt.said
    assert learnt.settings["ADF_DECOY__MEMBER_ROWS"] == "people_teams.person_id>team_id"
    assert any("shown to people who do not stand in `people_topics`" in x for x in learnt.said)
    assert learnt.overrides["people:ordinary"] == "owner" and any("The role `owner` sounds like somebody who runs the site" in x for x in learnt.said)
    assert learnt.login["path"] == f"{API}/session/login" and not any("sign in" in x for x in learnt.missing)
    plan = _plan(there)
    assert {t for t, about in plan.tables.items() if about.personal} == {"people", "signed_in", "teams", "people_teams", "tasks", "remarks", "people_topics", "invitations"}


def test_without_being_told_nothing_changes(there):
    """The answer comes from the application. The tables alone could be a course and its students."""
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        plan = twin.read_plan(conn)
        assert not plan.tables["teams"].personal and not twin.households(conn, plan)
        assert twin.memberships(plan.tables, plan.identity).keys() == {"teams", "topics"}


def test_the_first_of_a_team_stands_for_all_of_it(there):
    plan = _plan(there)
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        owners = twin._owners(conn, plan)
        assert set(owners["tasks"].values()) == {person(n)["id"] for n in (0, 3, 5, 7)} == set(owners["teams"].values())
        assert twin.households(conn, plan) == {person(n)["id"]: person(first)["id"] for n, first in ((0, 0), (1, 0), (2, 0), (3, 3), (4, 3), (5, 5), (6, 5)) if n != first}


def test_the_judge_knows_who_works_together(there):
    site, learnt = there
    new = "11111111-2222-4333-8444-555555555555"            # what the task was called on that day, and is not called here
    sent = [_in("member", 1), _get("member", "/tasks"), _get("member", f"/tasks/{task('harbour', 1)}"),
            _in("adds", 4), Sent("adds", "POST", f"{API}/tasks", body=json.dumps({"title": "Buy rope", "note": "blue"}), kind=JSON, signed=True, status=200), _get("adds", f"/tasks/{new}"),
            Sent("adds", "PUT", f"{API}/tasks/{new}", body=json.dumps({"title": "Buy two ropes"}), kind=JSON, signed=True, status=200),
            _in("reads", 1), _get("reads", f"/tasks/{task('orchard', 1)}"),
            _in("alters", 6), Sent("alters", "PUT", f"{API}/tasks/{task('harbour', 2)}", body=json.dumps({"title": "Mine now"}), kind=JSON, signed=True, status=200), _get("alters", f"/tasks/{task('harbour', 2)}")]
    judge = Judge(site, learnt, sent, seed=3)
    found = {v.session: v for v in judge.judge()}
    assert {s for s, v in found.items() if v.hostile} == {"reads", "alters"}, {s: v.of_others for s, v in found.items()}
    assert not judge.unlike_the_log, [sent[i].path for i in judge.unlike_the_log]
    assert not found["adds"].in_vain, "they read the task again that they had written themselves"


def _wants(who: str, email: str, status: int) -> Sent:
    return Sent(who, "PUT", f"{API}/me", body=json.dumps({"email": email}), kind=JSON, signed=True, status=status)


def test_a_name_that_is_taken_and_a_list_in_another_order(there):
    """Practice on Homebox took both for data of others. Whoever chooses an address that somebody has hears so, and is no attacker; and so many people tried are counted, up to the limit for pages that show several."""
    site, learnt = there
    of = lambda n: person(n)["email"]
    judge = Judge(site, learnt, [_in("taken", 1), _get("taken", "/colours"), _wants("taken", of(3), 500), _wants("taken", "free@mail.test", 200), _get("taken", "/me"),
                                 _in("tries", 7), *[_wants("tries", of(n), 500) for n in range(7)]], seed=3)
    found = {v.session: v for v in judge.judge()}
    assert not found["taken"].hostile and found["taken"].looked_up == [2] and found["taken"].people_looked_up == 1, found["taken"]
    assert judge.loose[1] == {""} and not found["taken"].unsure
    assert found["tries"].people_looked_up == 3 and not found["tries"].hostile, "three teams besides their own, and a team counts once"


def test_whoever_changes_what_is_others_is_named_and_a_victim_is_not(there):
    """On Homebox the judge cleared everybody who wrote into others' things and was shown nothing. `teach` took them for examples of honest people."""
    from adf.protect.retest import judge_day
    site, learnt = there
    put = lambda who, path, **body: Sent(who, "PUT", API + path, body=json.dumps(body), kind=JSON, signed=True, status=200)
    sent = [_in("alters", 6), put("alters", f"/tasks/{task('harbour', 2)}", title="Mine now"), _in("own", 1), put("own", f"/tasks/{task('harbour', 1)}", title="Paint it green"),
            _in("adds", 7), Sent("adds", "POST", f"{API}/people", body=json.dumps({"person": person(3)["id"]}), kind=JSON, signed=True, status=200),
            _in("victim", 3), _get("victim", "/tasks"), _get("victim", "/mates"), _get("adds", "/mates")]
    judge = judge_day(site, learnt, sent, seed=3)
    found = {v.session: v for v in judge.judge()}
    assert found["alters"].changed == [1] and not found["alters"].of_others and found["alters"].hostile
    assert not found["own"].hostile and not found["victim"].hostile, "whoever is made a member by somebody else has done nothing"
    assert 2 in found["adds"].of_others, "and whoever did it is shown somebody else's address"
    assert not judge.unlike_the_log
    assert not {v.session for v in Judge(site, learnt, sent, seed=3).judge() if v.hostile} & {"alters", "victim"}


def test_the_page_of_the_day_says_what_was_changed(there):
    from adf.protect.day import Case, Day, page
    from adf.protect.retest import judge_day
    site, learnt = there
    sent = [_in("alters", 6), Sent("alters", "PUT", f"{API}/tasks/{task('harbour', 2)}", body='{"title": "Mine now"}', kind=JSON, signed=True, status=200, at="2026-12-31T10:00:00")]
    judge = judge_day(site, learnt, sent, seed=3)
    [v] = judge.judge()
    changed = judge.altered("alters")
    assert len(changed) == 1 and person(6)["email"] not in "".join(changed) and list(changed.values()) == [{"update tasks.title"}]
    text = page(Day(2, 1, "2026-12-31T10:00:00", "2026-12-31T10:00:00", [Case(v, sent, None, "would not have moved them", changed)]))
    assert "<h1>1 visitor changed private data of 1 person</h1>" in text and "1 of 2 requests changed what is others" in text and "changed: update tasks.title" in text


def test_the_order_of_a_list_counts_where_it_is_always_the_same():
    from adf.protect.breach import _shuffled
    a, b = (200, {"[0].n": ["Ada"], "[1].n": ["Bob"]}), (200, {"[0].n": ["Bob"], "[1].n": ["Ada"]})
    assert _shuffled([a, a, b]) == {""} and not _shuffled([a, a, a]) and not _shuffled([a, (200, {"[0].n": ["Bob"], "[1].n": ["Eve"]})])


def test_the_report_names_all_of_the_team(there):
    site, learnt = there
    from adf.protect.breach import Investigation
    said = lambda n: Investigation(site, learnt, [_in("v", n), _get("v", "/tasks"), _get("v", f"/tasks/{task('orchard', 1)}")], seed=4).run()
    stranger, member = said(1), said(4)
    assert len(stranger.people) == 1 and all(person(n)["email"] in stranger.people[0].called for n in (3, 4)) and stranger.complete
    assert not member.people and member.complete


def test_practice_writes_my_team_into_what_is_others(there):
    from types import SimpleNamespace as N

    from adf.protect.practise import Sparring
    me = N(plan=_plan(there), people=there[0].database, _mine={person(4)["id"]})
    me._households = lambda: Sparring._households(me)
    (mine, theirs), = me._households().values()
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        called = dict(conn.execute("SELECT id, name FROM teams"))
    assert [called[k] for k in mine] == ["Team orchard"] and {called[k] for k in theirs} == {"Team harbour", "Team lantern", "Team granite"}
    me._one_of_each = lambda *a: Sparring._one_of_each(me, *a)
    some = Sparring._some_of(me, f"{API}/tasks/{{id}}")
    assert len(some) == 3 and len({next(t for t in teams_app.TEAMS for k in range(3) if task(t, k) == x) for x in some}) == 3, "one each of three teams"
    assert Sparring._some_of(me, f"{API}/nothing/{{id}}") == [1, 2, 3]
    assert Sparring._owner_in(me, _get("", f"/tasks/{task('harbour', 1)}"), "tasks") == [("team_id", mine[0]), ("teamId", mine[0])]


def test_practice_finds_the_holes_and_a_repair_closes_them(there, tmp_path, monkeypatch):
    """Every thing in the log was made on that day, so it is called otherwise here, in every single test."""
    from adf.protect import practise
    from adf.protect.teach import site_dialect
    monkeypatch.setattr(practise, "MOST", 110)                  # each request of the day gives its first attempts first
    monkeypatch.setattr(practise, "AGAIN", 10)
    site, learnt = there
    new, said = "11111111-2222-4333-8444-555555555555", "66666666-2222-4333-8444-555555555555"
    write = lambda who, method, path, **body: Sent(who, method, API + path, body=json.dumps(body), kind=JSON, signed=True, status=200)
    sent = [_in("a", 3), write("a", "POST", "/tasks", title="Buy rope", note="blue"), _get("a", f"/tasks/{new}"), write("a", "PUT", f"/tasks/{new}", title="Buy two ropes"),
            write("a", "POST", f"/tasks/{new}/remarks", words="the thick one"), write("a", "PUT", f"/remarks/{said}", words="the thin one")]
    found = {}
    for version in ("", " right"):
        there_ = Site(site.start + version, site.database)
        seen = practise.Sparring(there_, learnt, sent, tmp_path / f"p{version.strip()}", seed=9, say=lambda *_: None)
        found[version] = {(f.steps[-1].method, f.steps[-1].path.split("/")[3], f.steps[-1].path.count("/"), f.does) for f in seen.practise(site_dialect(learnt.settings)).found}
        assert not seen.dropped, "each request of the day is asked by an invented person too"
    assert found[""] >= {("GET", "tasks", 4, "reads"), ("PUT", "tasks", 4, "changes"), ("POST", "tasks", 5, "changes"), ("PUT", "remarks", 4, "changes")}, found[""]
    assert not found[" right"]


def test_what_practice_finds_becomes_tests_for_a_repair(there, tmp_path, monkeypatch):
    """Nobody has attacked. The one hole is written down with an invented person, open on this version and closed on the right one."""
    from adf.protect import practise
    from adf.protect.retest import retest
    monkeypatch.setattr(practise, "MOST", 40)
    monkeypatch.setattr(practise, "AGAIN", 0)
    site, learnt = there
    sent = [_in("a", 1), _get("a", "/tasks"), _get("a", f"/tasks/{task('harbour', 1)}")]
    tests = practise.OwnHoles(site, learnt, sent, tmp_path / "holes", seed=9, say=lambda *_: None).make()
    (hole,) = tests.holes
    assert hole.form.startswith(f"GET {API}/tasks/*") and hole.does.startswith("reads") and not hole.visits and "used by nobody yet" in hole.used(), hole
    for version, closed in (("", False), (" right", True)):
        said = retest(tmp_path / "holes", Site(site.start + version, site.database))
        assert said.results[0].closed is closed, (version, said.lines())


def test_the_owner_of_a_team_does_not_run_the_site(there):
    """On Homebox everybody who joins is an `owner`. Taken for administrators they could have changed anything, and nobody would have been told."""
    from adf.proxy.trial import staff_in
    asked, plain = _plan(there), _plan(there, **{"people:ordinary": ""})
    with contextlib.closing(sqlite3.connect(there[0].database)) as conn:
        assert staff_in(conn, plain) == {person(n)["id"] for n in (0, 3, 5, 7)} and not staff_in(conn, asked)
        assert staff_in(conn, asked, "owner") == staff_in(conn, plain), "whoever is told so by the operator believes it"
        conn.execute("UPDATE people SET role = 'admin' WHERE id = ?", (person(1)["id"],))
        assert staff_in(conn, asked) == {person(1)["id"]}
        conn.rollback()
    assert twin.Plan.load(_saved(asked, there)).tables["people"].ordinary == ["owner"]


def _saved(plan: twin.Plan, there) -> Path:
    plan.save(path := Path(there[0].database).with_suffix(".plan.json"))
    return path


def test_it_says_so_if_it_could_compare_nothing():
    from adf.protect.judge import BLIND, Verdict, lines
    assert lines([Verdict("a", 10, [], unsure=1), Verdict("b", 10, [])]) == ["ok       a: 10 requests, nothing of others. NOT COMPARED: 1, which two copies with the same data answered differently",
                                                                              "ok       b: 10 requests, nothing of others"]
    assert lines([Verdict("a", 10, [], unsure=9)])[-1] == BLIND == lines([Verdict("a", 10, [], unlike=3)])[-1]


def test_a_word_that_several_people_have_is_nobodys(there):
    """Beside every sign-in stands what it is good for, `mail`. Taken for their own word, it made another field of `email`, and nobody could sign in on half of the copies."""
    site, learnt = there
    judge = Judge(site, learnt, [_in("a", 1), _get("a", "/tasks")], seed=3)
    judge.judge()
    unit = judge._unit(person(1)["id"])
    mine = {cell for cell, u in judge.unit_of.items() if u == unit}
    assert "mail" in judge._of_several() and "mail" in {judge.values[c] for c in mine}
    said = json.loads(judge._words_in(judge.sent[0], mine, judge.seeds[1])[2])
    assert said.keys() == {"email", "password"} and said["email"] != person(1)["email"]


def test_a_copy_that_says_too_many_requests_proves_nothing(there):
    """Homebox stops those who mistype too often. Each copy counts for itself, so one stops them earlier than the next, and that looked like somebody else's data."""
    site, learnt = there
    wrong = replace(_in("mistypes", 2), status=401, body=json.dumps({"email": person(2)["email"], "password": "Wrong-1"}))
    judge = Judge(Site(site.start + " hasty", site.database), learnt, [*[wrong] * 6, _in("reads", 1), _get("reads", f"/tasks/{task('orchard', 1)}")], seed=3)
    assert {v.session for v in judge.judge() if v.hostile} == {"reads"} and judge.too_fast


def test_whose_change_it_was(there, tmp_path):
    plan = _plan(there)
    (tmp_path / "a.db").write_bytes(Path(there[0].database).read_bytes())
    trial = Trial(str(tmp_path / "a.db"), plan, str(tmp_path / "a.db"))
    own = lambda n: [type("Own", (), {"key": person(n)["id"], "ref": f"p{person(n)['id']}", "names": {}})()]
    try:
        with contextlib.closing(sqlite3.connect(tmp_path / "a.db")) as conn:
            conn.execute("UPDATE tasks SET title = 'x' WHERE id = ?", (task("harbour", 0),))
            conn.commit()
        touched = trial.touched()
        assert touched == [Touch("tasks", "update", touched[0].row, ("title",), person(0)["id"])]
        assert trial._stand_for({person(2)["id"]}) == {person(0)["id"]} and trial._stand_for({person(7)["id"]}) == {person(7)["id"]}
        trial._row = lambda one: one.key
        assert not trial.not_theirs(touched, own(2), "/") and trial.not_theirs(touched, own(3), "/")
    finally:
        trial.close()


def test_a_whole_number_is_turned_back_as_the_program_writes_it(there, tmp_path):
    """1557.0 in the database, and 1557 in the answer of a program that is not written in Python."""
    plan = twin.prepare(Path(there[0].database), tmp_path, seed=3, overrides=there[1].overrides | {"tasks.cost": "number"})
    view = twin.load_overlay(tmp_path, seed=3)
    with contextlib.closing(sqlite3.connect(tmp_path / "twin.sqlite")) as conn:
        invented = [c for (c,) in conn.execute("SELECT cost FROM tasks ORDER BY rowid LIMIT 3")]
    assert plan.tables["tasks"].kinds["cost"] == "number"
    known = view.account(person(0)["email"])
    for k, b in enumerate(invented):
        real = 1500 + 10 * k
        assert b != real
        if float(b).is_integer():
            assert view.for_owner(known, f'{{"cost":{int(b)}}}') == f'{{"cost":{real}}}'
        assert view.for_owner(known, f'{{"cost":{b}}}') == f'{{"cost":{float(real) if float(b).is_integer() else real}}}'


def test_argon2_is_kept_as_it_was():
    from argon2 import PasswordHasher
    stored = PasswordHasher(time_cost=1, memory_cost=64, parallelism=1).hash("Plum-4821")
    assert stored_password.is_known(stored) and stored_password.opens(stored, "Plum-4821") and not stored_password.opens(stored, "Plum-4822")
    other = stored_password.stored_like(stored, "Quilt-7", "b" * len(stored_password.salt_of(stored)))
    assert PasswordHasher().verify(other, "Quilt-7")
