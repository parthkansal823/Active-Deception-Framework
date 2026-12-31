"""The detector learns by itself, night after night (adf/protect/grow.py)."""

from __future__ import annotations

import json
import os
import random
import stat
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pytest

from adf.features.taught import Taught
from adf.protect import grow
from adf.protect.grow import Memory, Tally, current, night, put, shape, tonight
from adf.protect.learn import Learnt
from adf.protect.site import Site
from adf.protect.teach import Lesson, first_moved, learn, visits
from tests import clinic_versions
from tests.test_practise import SETTINGS
from tests.test_practise import _honest as honest_in_the_clinic
from tests.test_retest import LOGIN, P, _get, _signs_in
from tests.test_taught import SECOND_ONLY, SITE, a_day, exporter, record

STAFF = "GET /users/_debug ?"


# -- what is remembered ------------------------------------------------------------------------------

def test_a_visit_is_remembered_without_anybody_in_it():
    asks = [record("a", 0, "GET", "/users/asha/orders", "note=Asha+Rao&page=3"), record("a", 1, "GET", "/orders/4711"), record("a", 2, "GET", "/orders/4711", "q=x%27+OR+1%3D1--"),
            record("a", 3, "POST", "/notes", body='{"visibility": "PRIVATE", "password": "hunter2", "title": "to Bela", "n": [7, true, null]}')]
    seen = visits(asks, {"a": {asks[1].ts}}, SECOND_ONLY)
    taught, _ = learn([*seen, *a_day(1)], SITE)
    v = shape(seen[0], taught)
    kept = json.dumps([[r.request.path, r.request.query, r.request.body, r.session.session_id, r.ts] for r in v.records])
    assert not any(x in kept for x in ("asha", "Asha", "Rao", "Bela", "hunter2", "4711")) and "PRIVATE" in kept
    look = lambda r: taught.look(r.request.method, r.request.path, r.request.query, r.request.body, r.request.content_type)
    assert [look(r).form for r in v.records] == [look(r).form for r in seen[0].records]
    assert look(v.records[1]).target == look(v.records[2]).target.partition("\x1f")[0], "the same order is still the same one"
    assert v.base == seen[0].base and v.harmful == {1}


def test_whoever_shows_nothing_new_is_not_kept_twice(tmp_path):
    memory = Memory()
    for n in range(3):
        night(memory, a_day(n), [], SITE)
    few = len(memory.visits)
    assert 0 < few < 30 and memory.night == 3 and [h["night"] for h in memory.history] == [1, 2, 3]
    memory.save(tmp_path / "memory.json")
    again = Memory.load(tmp_path / "memory.json")
    assert (tmp_path / "memory.json").stat().st_mode & 0o77 == 0
    assert [v.harmful for v in again.visits] == [v.harmful for v in memory.visits] and again.seen == memory.seen
    night(again, a_day(3), [], SITE)
    assert len(again.visits) <= few + 3


def test_what_does_not_come_again_is_forgotten_in_the_end(monkeypatch):
    monkeypatch.setattr(grow, "NIGHTS", 3)
    memory = Memory()
    night(memory, a_day(1), [], SITE)
    assert any(v.hostile for v in memory.visits)
    for n in range(4):
        night(memory, a_day(9 + n, walkers=0, exporters=0), [], SITE)
    assert not any(v.hostile for v in memory.visits)


# -- the nights --------------------------------------------------------------------------------------

def test_what_was_learnt_once_is_still_known_when_nobody_attacks():
    """On the first day two kinds of attackers come, and then none for three days. A detector that learnt from the last day alone would have forgotten them."""
    memory, old = Memory(), None
    for n in range(4):
        found = night(memory, a_day(n) if n == 0 else a_day(n, walkers=0, exporters=0), [], SITE, old=old)
        old = found.lesson.taught, np.array(found.lesson.weights)
        assert found.taken and found.after.moved == 0
    tomorrow = a_day(20)
    assert all((first_moved(v, *old) is not None) == v.hostile for v in tomorrow)
    alone = learn(a_day(3, walkers=0, exporters=0), SITE)
    assert not any(first_moved(v, *alone) is not None for v in tomorrow)


def test_it_is_marked_before_it_learns():
    memory = Memory()
    first = night(memory, a_day(1, walkers=0), [], SITE)
    assert (first.today.hostile, first.today.caught) == (5, 0) and first.after.caught == 5
    second = night(memory, a_day(2), [], SITE, old=(first.lesson.taught, np.array(first.lesson.weights)))
    assert (second.today.hostile, second.today.caught) == (10, 5), "the walkers are new to it"
    assert second.after.caught == second.after.hostile and "5 of 10 visitors" in second.lines()[0]


def test_practice_teaches_before_anybody_has_attacked():
    rng = random.Random(3)
    here, at = exporter("practice-0", rng)
    own = visits(here, {"practice-0": {here[n].ts for n in at}}, SECOND_ONLY)
    found = night(Memory(), a_day(1, walkers=0, exporters=0), own, SITE)
    by = found.lesson.taught, np.array(found.lesson.weights)
    assert [v.session[:3] for v in a_day(2, walkers=0) if first_moved(v, *by) is not None] == ["exp"] * 5


def test_a_hole_that_was_closed_is_forgotten_after_two_nights():
    """The site has got a new version, and what gave everybody away is an ordinary page now."""
    memory, asked = Memory(), [record("", 0, "GET", "/users/_debug")]
    vain = [x.request for x in asked]
    found = night(memory, a_day(1, walkers=0), [], SITE)
    assert STAFF in found.lesson.taught.harm
    quiet = lambda n: a_day(n, walkers=0, exporters=0)
    found = night(memory, quiet(2), [], SITE, in_vain=vain)
    assert found.forgotten == 0 and STAFF in found.lesson.taught.harm, "once may be chance"
    found = night(memory, quiet(3), [], SITE, in_vain=vain)
    assert found.forgotten > 0 and STAFF not in found.lesson.taught.harm and not any(v.hostile for v in memory.visits)
    assert any("forgotten" in x for x in found.lines())


def test_a_hole_that_is_still_open_is_not_forgotten():
    """Tried in vain in one place, and somebody got through it all the same."""
    memory, vain = Memory(), [record("", 0, "GET", "/users/_debug").request]
    for n in range(1, 5):
        found = night(memory, a_day(n, walkers=0, exporters=5 * (n % 2)), [], SITE, in_vain=vain)
        assert STAFF in found.lesson.taught.harm and not found.forgotten


def test_a_worse_detector_is_not_taken(monkeypatch):
    memory = Memory()
    first = night(memory, a_day(1), [], SITE)
    old = first.lesson.taught, np.array([first.lesson.weights[0], 0.0])
    monkeypatch.setattr(grow, "learn", lambda seen, known: (learn(seen, known)[0], np.array([4.0, 2.0])))      # moves honest visitors as well
    busy = visits([record("busy", n, "GET", f"/orders/{n}") for n in range(3)], {"busy": set()}, SECOND_ONLY)
    found = night(memory, [*a_day(2), *busy], [], SITE, old=old)
    assert not found.taken and list(found.lesson.weights) == [round(float(x), 6) for x in old[1]] and "the old one stays" in "\n".join(found.lines())


def test_first_of_all_nobody_is_moved_without_reason():
    a, b = Tally(10, 10, 20, 0, 50, 1), Tally(10, 2, 20, 15, 50, 0)
    assert b.no_worse(a) and not a.no_worse(b) and Tally(10, 3, 20, 15, 50, 0).no_worse(b) and not Tally(10, 2, 20, 16, 50, 0).no_worse(b)


def test_who_was_moved_wrongly_is_an_example_the_next_day():
    """Three visitors open a page that the detector took for an attack. The judge has asked the application for what the decoy was asked for, and it was nobody else's."""
    learnt = night(Memory(), a_day(1, walkers=0), [], SITE)
    old = learnt.lesson.taught, np.array(learnt.lesson.weights)
    asks = [r for i in range(3) for r in [record(f"m{i}", 0, "GET", "/"), record(f"m{i}", 1, "GET", "/users/_debug", in_decoy=True)]]
    cleared = {f"m{i}": set() for i in range(3)}
    assert not visits(asks, cleared, SECOND_ONLY), "without the judge's word nobody knows"
    there = visits(asks, cleared, SECOND_ONLY, moved_too=True)
    memory = Memory()
    found = night(memory, [*a_day(2, walkers=0, exporters=0), *there], [], SITE, old=old)
    assert found.today.moved == 3 and found.taken and found.after.moved == 0
    assert not any(first_moved(v, found.lesson.taught, np.array(found.lesson.weights)) is not None for v in there)


# -- one night with a real site ------------------------------------------------------------------------

def _log(path: Path, visitors: dict, moved: str = "") -> Path:
    """What the proxy would have written."""
    from adf.protect.practise import _record
    with open(path, "a", encoding="utf-8") as f:
        for name, sent in visitors.items():
            for k, s in enumerate(sent):
                r = _record(s, name, k, datetime.now(UTC).isoformat())
                r.request.header_order = ["host", "authorization"] if s.signed else ["host"]
                f.write(r.to_json_line() + "\n")
    return path


@pytest.fixture(scope="module")
def two_nights(tmp_path_factory):
    folder = tmp_path_factory.mktemp("grows")
    now = Site(f"{sys.executable} -B {Path(clinic_versions.__file__)} {{port}} {{data}} 'as it is'", str(clinic_versions.fill(folder / "clinic.db")))
    learnt, home, log = Learnt(login=LOGIN, settings=SETTINGS), folder / "site", folder / "proxy.jsonl"
    first = tonight(now, now, learnt, home, [_log(log, {"a": honest_in_the_clinic("a", 5), "b": honest_in_the_clinic("b", 6)})], seed=17, say=lambda _: None)
    taught = (home / "taught.json").read_bytes()
    walk = [_signs_in("walk", P[2]["username"]), *(_get("walk", f"/api/patients/{n}", signed=True) for n in range(8, 20))]
    _log(log, {"walk": walk, "c": honest_in_the_clinic("c", 9)})
    second = tonight(replace(now, database=str(home / "then.sqlite")), now, learnt, home, [log], seed=18, practise=False, say=lambda _: None)
    return home, first, taught, second


def test_the_first_night_begins_with_nobody_who_attacked(two_nights):
    _, first, _, _ = two_nights
    assert first.today.hostile == 0 and first.taken and any(first.lesson.weights) and first.after.hostile > 0 and any("nobody has made" in x for x in first.lines())


def test_the_next_day_the_first_attacker_is_caught(two_nights):
    _, _, _, second = two_nights
    assert (second.today.hostile, second.today.caught, second.today.cleared, second.today.moved) == (1, 1, 1, 0), "only the visitors of that day count, and all of them"
    assert 0 < second.today.answered < second.today.harmful


def test_what_a_night_leaves_behind(two_nights):
    home, _, taught, second = two_nights
    assert (home / "taught.before").read_bytes() == taught and all(f.stat().st_mode & 0o77 == 0 for f in home.iterdir()), [(f.name, stat.filemode(f.stat().st_mode)) for f in home.iterdir()]
    assert {f.name for f in home.iterdir()} == {"taught.json", "taught.before", "memory.json", "then.sqlite"}
    kept = (home / "memory.json").read_text(encoding="utf-8") + (home / "taught.json").read_text(encoding="utf-8")
    assert second.remembered > 0 and not any(str(x[k]) in kept for x in P for k in ("username", "email", "phone", "full_name"))
    now = current(home / "taught.json")
    assert list(now[1]) == list(second.lesson.weights) and now[0].harm == second.lesson.taught.harm


def test_a_day_without_visitors_changes_nothing(two_nights):
    home, *_ = two_nights
    before = {f.name: f.read_bytes() for f in home.iterdir()}
    now = Site("nothing", str(home / "then.sqlite"))
    assert tonight(now, now, Learnt(login=LOGIN, settings=SETTINGS), home, [home.parent / "proxy.jsonl"], seed=1, say=lambda _: None) is None
    assert before == {f.name: f.read_bytes() for f in home.iterdir()}


# -- a proxy that goes on while it learns ----------------------------------------------------------------

def test_a_proxy_takes_the_new_detector_while_it_runs(tmp_path, monkeypatch):
    from adf import config
    from adf.meter import DualMeter
    from adf.policy.engine import DecisionPolicy
    from adf.proxy.proxy import Proxy
    path = tmp_path / "taught.json"
    put(Lesson(Taught(), (0.0, 0.0), 0, 0), path)
    for k, v in {"METER": "taught", "TAUGHT": str(path), "TAUGHT_AGAIN_SECONDS": "0.000001"}.items():
        monkeypatch.setenv(f"ADF_APPLICATION__{k}", v)
    monkeypatch.setenv("ADF_LOGGING__LOG_DIR", str(tmp_path))
    monkeypatch.setattr(config, "_SYSTEM", None)
    proxy = Proxy(meter=DualMeter.load(path), policy=DecisionPolicy.from_config())
    proxy._state_of("somebody")
    first, before = proxy.dialect.taught, proxy.meter
    proxy._state_of("somebody")
    assert proxy.meter is before, "the same file is not read again"
    taught, w = learn(a_day(1), SITE)
    put(Lesson(taught, (float(w[0]), float(w[1])), 1, 1), path)
    os.utime(path, ns=(1, 1))
    proxy._state_of("somebody")
    assert STAFF in proxy.dialect.taught.harm and STAFF not in first.harm and proxy.meter is not before
    path.write_text("{", encoding="utf-8")
    now = proxy.dialect.taught
    proxy._state_of("somebody else")
    assert proxy.dialect.taught is now, "half a file changes nothing"


def test_nobody_pushes_the_attacks_out_of_the_memory(monkeypatch):
    """Somebody comes in a thousand harmless forms, so that what was learnt from the attack of yesterday has no room any more."""
    monkeypatch.setattr(grow, "MOST", 40)
    memory = Memory()
    night(memory, a_day(1), [], SITE)
    before = [v.session for v in memory.visits if v.hostile]
    flood = visits([record(f"f{i}", 0, "GET", "/books", "&".join(f"f{k}={i}" for k in range(i % 7 + 1)) + f"&x{i}=1") for i in range(200)], {f"f{i}": set() for i in range(200)}, SECOND_ONLY)
    found = night(memory, [*a_day(2, walkers=0, exporters=0), *flood], [], SITE)
    assert before and [v.session for v in memory.visits if v.hostile] == before and len(memory.visits) <= 40
    assert STAFF in found.lesson.taught.harm


def test_whoever_runs_the_site_is_known_by_their_role_of_this_morning(tmp_path):
    import contextlib
    import sqlite3
    database = clinic_versions.fill(tmp_path / "clinic.db")
    with contextlib.closing(sqlite3.connect(database)) as conn:
        conn.execute("ALTER TABLE patients ADD COLUMN role TEXT DEFAULT 'patient'")
        conn.execute("UPDATE patients SET role = 'admin' WHERE id = 3")
        conn.commit()
    now = Site(f"{sys.executable} -B {Path(clinic_versions.__file__)} {{port}} {{data}} 'as it is'", str(database))
    looks = lambda who, n: [_signs_in(who, P[n - 1]["username"]), *(_get(who, f"/api/patients/{k}", signed=True) for k in range(8, 14))]
    learnt, home, log = Learnt(login=LOGIN, settings=SETTINGS), tmp_path / "site", tmp_path / "proxy.jsonl"
    run = lambda **more: tonight(now, now, learnt, home, [log], seed=5, practise=False, say=lambda _: None, **more)
    _log(log, {"boss": looks("boss", 3), "thief": looks("thief", 4), "c": honest_in_the_clinic("c", 9)})
    first = run()
    assert (first.today.hostile, first.today.cleared) == (1, 2), "the thief alone"
    with contextlib.closing(sqlite3.connect(database)) as conn:
        conn.execute("UPDATE patients SET role = 'admin' WHERE id = 4")         # the thief has got themselves the role in the night
        conn.commit()
    _log(log, {"thief again": looks("thief again", 4), "d": honest_in_the_clinic("d", 9)})
    second = run()
    assert (second.today.hostile, second.today.cleared, second.new_staff) == (0, 1, 1) and "--new-staff-is-right" in "\n".join(second.lines())
    assert not any(str(P[3][k]) in (home / "memory.json").read_text(encoding="utf-8") for k in ("username", "email"))
    _log(log, {"thief later": looks("thief later", 4)})
    third = run(accept_staff=True)
    assert (third.today.hostile, third.today.cleared, third.new_staff) == (0, 1, 0)


# -- the commands ---------------------------------------------------------------------------------------

@pytest.fixture
def folder(tmp_path) -> Path:
    site = Site(f"{sys.executable} -B {Path(clinic_versions.__file__)} {{port}} {{data}} 'as it is'", str(clinic_versions.fill(tmp_path / "clinic.db")))
    home = tmp_path / "site"
    (home / "logs").mkdir(parents=True)
    site.save(home / "site.json")
    Learnt(login=LOGIN, settings=SETTINGS).save(home / "learnt.json")
    return home


def test_one_night_as_a_command(folder, monkeypatch, capsys):
    from adf.protect import __main__ as command
    walk = [_signs_in("walk", P[2]["username"]), *(_get("walk", f"/api/patients/{n}", signed=True) for n in range(8, 20))]
    _log(folder / "logs" / "proxy.jsonl", {"walk": walk, "c": honest_in_the_clinic("c", 9)})
    monkeypatch.setattr(sys, "argv", ["adf.protect", "grow", "--site", str(folder), "--without-practice"])
    assert command.main() == 0
    said = capsys.readouterr().out
    assert "0 of 1 visitors who got data of others would have been moved" in said and "The new detector is taken." in said
    assert "GET /api/patients/*" in current(folder / "taught.json")[0].personal and current(folder / "taught.json")[1].any()


def test_serving_and_learning_end_together(folder):
    import time

    from adf.protect.__main__ import growing
    with growing(folder, 24):
        for _ in range(300):
            if grow.begun(folder) and (folder / "then.sqlite").exists():
                break
            time.sleep(0.1)
        assert grow.begun(folder) and Memory.load(folder / "memory.json").until, "its first day begins at once"
    assert not (folder / "taught.json").exists()
    with growing(folder, 0):
        pass
