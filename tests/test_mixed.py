"""Values that several people share, handed round (adf/decoy/mixed.py, `learn --mix`)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

import httpx
import pytest

from adf.decoy import twin
from adf.decoy.mixed import Mixed, _with
from adf.protect import check, mix
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.serve import protected
from adf.protect.site import Copy, Site, free_ports
from adf.protect.trace import remember
from demo import clinic

MIX = {"patients.diagnosis": "mixed"}
PEOPLE = clinic.people()
SHARED = {ill for ill, n in Counter(p["diagnosis"] for p in PEOPLE).items() if n > 1}


@pytest.fixture(scope="module")
def database(tmp_path_factory) -> Path:
    return clinic.fill(tmp_path_factory.mktemp("clinic") / "clinic.db")


def _ills(folder: Path, name: str = "twin.sqlite") -> dict[int, str]:
    with contextlib.closing(sqlite3.connect(folder / name)) as conn:
        return dict(conn.execute("SELECT id, diagnosis FROM patients"))


def _mixed(database: Path, folder: Path, seed: int = 3) -> twin.Overlay:
    make_twin(database, folder, seed, MIX)
    return twin.load_overlay(folder, seed=seed)


def test_without_it_the_illness_beside_an_invented_name_is_the_real_one(database, tmp_path):
    make_twin(database, tmp_path / "t", 3, {})
    ills = _ills(tmp_path / "t")
    assert all(ills[p["id"]] == p["diagnosis"] for p in PEOPLE if p["diagnosis"] in SHARED), "known and written down in docs/LIMITATIONS.md: whoever changes it changes every copy measured so far"


def test_it_is_right_no_more_often_than_a_guess(database, tmp_path):
    hits = tried = 0
    for seed in range(25):
        make_twin(database, tmp_path / f"{seed}", seed, MIX)
        ills = _ills(tmp_path / f"{seed}")
        assert {ills[p["id"]] for p in PEOPLE if p["diagnosis"] in SHARED} <= SHARED, "only words the application knows"
        here = [ills[p["id"]] == p["diagnosis"] for p in PEOPLE if p["diagnosis"] in SHARED]
        hits, tried = hits + sum(here), tried + len(here)
    often = Counter(p["diagnosis"] for p in PEOPLE if p["diagnosis"] in SHARED)
    guess = sum((n / often.total()) ** 2 for n in often.values())
    assert abs(hits / tried - guess) < 0.05, (hits / tried, guess)


def test_what_others_see_does_not_depend_on_what_is_there(database, tmp_path):
    """Two people change places in the real database. Nobody who looks at their rows can notice."""
    a, b = next((p, q) for p in PEOPLE for q in PEOPLE if {p["diagnosis"], q["diagnosis"]} <= SHARED and p["diagnosis"] != q["diagnosis"])
    other = tmp_path / "other.db"
    other.write_bytes(database.read_bytes())
    with contextlib.closing(sqlite3.connect(other)) as conn:
        conn.execute("UPDATE patients SET diagnosis = ? WHERE id = ?", (b["diagnosis"], a["id"]))
        conn.execute("UPDATE patients SET diagnosis = ? WHERE id = ?", (a["diagnosis"], b["id"]))
        conn.commit()
    make_twin(database, tmp_path / "one", 5, MIX), make_twin(other, tmp_path / "two", 5, MIX)
    assert _ills(tmp_path / "one") == _ills(tmp_path / "two") and _ills(tmp_path / "one", "source.sqlite") != _ills(tmp_path / "two", "source.sqlite")


def test_everybody_has_a_table_that_can_be_read_backwards(database, tmp_path):
    overlay = _mixed(database, tmp_path / "t")
    tables = [overlay.mixed.table("diagnosis", f"p{p['id']}") for p in PEOPLE]
    assert all(set(t) == set(t.values()) == SHARED for t in tables) and len({tuple(sorted(t.items())) for t in tables}) > 20
    assert not overlay.mixed.has("diagnosis", "Something only one person has") and not overlay.mixed.has("full_name", "Asthma")


def test_its_owner_sees_what_is_really_there_and_others_are_left_alone(database, tmp_path):
    overlay = _mixed(database, tmp_path / "t")
    me, other = (next(p for p in PEOPLE if p["diagnosis"] in SHARED and p["id"] > n) for n in (0, 10))
    own = overlay.account(me["username"])
    with contextlib.closing(sqlite3.connect(tmp_path / "t" / "twin.sqlite")) as conn:
        conn.row_factory = sqlite3.Row
        there = {r["id"]: dict(r) for r in conn.execute("SELECT id, username, full_name, email, phone, diagnosis FROM patients")}
    said = json.loads(overlay.for_owner(own, json.dumps(there[me["id"]])))
    assert (said["full_name"], said["diagnosis"]) == (me["full_name"], me["diagnosis"])
    both = json.loads(overlay.for_owner(own, json.dumps({"patients": [there[other["id"]], there[me["id"]]]})))["patients"]
    assert both[0]["diagnosis"] == there[other["id"]]["diagnosis"] and both[1]["diagnosis"] == me["diagnosis"], "somebody else's row is not read with my table"
    nested = {"record": {"diagnosis": there[me["id"]]["diagnosis"]}, "of": {"name": there[me["id"]]["full_name"]}}
    assert json.loads(overlay.for_owner(own, json.dumps(nested)))["record"]["diagnosis"] == me["diagnosis"]


def test_what_is_typed_goes_in_through_the_same_table(database, tmp_path):
    overlay = _mixed(database, tmp_path / "t")
    own, ill = overlay.account(PEOPLE[0]["username"]), sorted(SHARED)[2]
    body = json.dumps({"diagnosis": ill})
    overlay.learn(own, body)
    sent = json.loads(overlay.body_into_twin(own, body))["diagnosis"]
    assert sent == overlay.mixed.table("diagnosis", "p1")[ill] and not own.values & {(own.key, ill)}
    assert overlay.fields_into_twin(own, f"diagnosis={sorted(SHARED)[2].replace(' ', '+').replace(',', '%2C')}") != body
    rare = json.dumps({"diagnosis": "Lyme disease"})
    overlay.learn(own, rare)
    assert "Lyme" not in overlay.body_into_twin(own, rare), "a word nobody else has is private as everything else"


def test_somebody_new_gets_a_table_and_keeps_it_after_a_restart(database, tmp_path):
    from adf.decoy.since import Since
    overlay = _mixed(database, tmp_path / "t")
    since, visitor, ill = Since(tmp_path / "t", overlay), twin.Own(), sorted(SHARED)[0]
    body = json.dumps({"username": "newcomer7", "password": "[REDACTED]", "diagnosis": ill})
    new = overlay.learn(visitor, body)
    overlay.accepted(None, new, by_twin=True)
    since.note(visitor, None, new, by_twin=True, drawn={})
    told = json.loads(overlay.body_into_twin(new, body))
    (ref,) = new.mixes
    assert not ref.startswith("p") and told["diagnosis"] == overlay.mixed.table("diagnosis", ref)[ill]
    again = twin.load_overlay(tmp_path / "t", seed=3)
    Since(tmp_path / "t", again)
    own = again.account("newcomer7")
    assert list(own.mixes) == [ref] and json.loads(again.for_owner(own, json.dumps({"username": told["username"], "diagnosis": told["diagnosis"]}))) == {"username": "newcomer7", "diagnosis": ill}
    later = twin.Own()
    again.learn(later, json.dumps({"diagnosis": ill}))
    assert set(later.mixes).isdisjoint(own.mixes), "the numbers of visitors begin again, their tables do not"


@pytest.mark.parametrize(("text", "old", "new", "out"), [
    ('{ "a" : "x",\n "b":[1, 2.50] }', ["x", 1, 2.5], ["y", 1, 2.5], '{ "a" : "y",\n "b":[1, 2.50] }'),
    ('{"a": "\\u0078", "a2": "x"}', ["x", "x"], ["x", "é\""], '{"a": "\\u0078", "a2": "é\\""}'),
    ('{"a": "x", "a": "y"}', ["y"], ["z"], '{"a": "x", "a": "y"}'),
])
def test_everything_else_in_an_answer_stays_letter_by_letter(text, old, new, out):
    assert _with(text, old, new) == out


def test_a_word_that_was_handed_round_identifies_nobody(database, tmp_path):
    """In the copy it may stand in one row only, and `trace` took every file with this illness in it for one about that patient (2026-12-30)."""
    once = 0
    for seed in range(6):
        folder = tmp_path / str(seed)
        folder.mkdir()
        plan, _ = make_twin(database, folder / "twin", seed, MIX)
        once += any(n == 1 and ill in SHARED for ill, n in Counter(_ills(folder / "twin").values()).items())
        said = json.loads(remember(folder, plan, seed).read_text(encoding="utf-8"))["of"]
        assert SHARED.isdisjoint(said) and any("@" in v for v in said)
    assert once, "none of these copies had such a word: try other seeds"


def test_nothing_happens_unless_a_column_is_declared(database, tmp_path):
    make_twin(database, tmp_path / "t", 3, {})
    overlay = twin.load_overlay(tmp_path / "t", seed=3)
    assert not overlay.mixed.words
    with contextlib.closing(sqlite3.connect(":memory:")) as conn:
        assert not Mixed(conn, twin.Plan("nobody", {}), {}, 1).has("diagnosis", "Asthma")


# -- the whole way: found, tried and served ----------------------------------------------------

START = f"{sys.executable} -B {Path(clinic.__file__)} {{port}} {{data}}"


@pytest.fixture(scope="module")
def tried(database):
    site, said = Site(START, str(database)), []
    learnt = Learner(site, seed=21, say=lambda *_: None).learn()
    without = check.Trial(site, learnt, seed=22).run()
    chosen = mix.choose(site, learnt, ["all", "patients.nothing"], seed=23, say=said.append)
    return site, learnt, without, chosen, said


def test_the_trial_says_what_stays_true_and_mixes_what_may_be_mixed(tried):
    site, learnt, without, chosen, said = tried
    n, true, chance = without.beside["patients.diagnosis"]
    assert n == true > 10 > chance and any(f"patients.diagnosis, {n} of {n} true" in line for line in without.lines())
    assert chosen == ["patients.diagnosis"] and learnt.overrides["patients.diagnosis"] == "mixed" and any("NOT MIXED: patients.nothing" in x for x in said)
    after = check.Trial(site, learnt, seed=24).run()
    n, true, _ = after.beside["patients.diagnosis"]
    assert after.passed and true < n / 2 and after.same == without.same


FINISHED = """
import sys
from pathlib import Path
sys.path.insert(0, {root!r})
from demo import clinic
from fastapi import Request
from fastapi.responses import HTMLResponse
import uvicorn
site = clinic.app(Path(sys.argv[2]) / "clinic.db")
me = next(r.endpoint for r in site.routes if r.path == "/api/me" and "GET" in r.methods)
clinic.SCRIPT += "\\nconst record=t=>api.get('/api/record',t);"
@site.get("/api/record")
def record(request: Request):
    x = me(request)
    return HTMLResponse(f"<h1>{{x['full_name']}}</h1><p>{{x['diagnosis']}}</p>") if isinstance(x, dict) else HTMLResponse("sign in", 401)
uvicorn.run(site, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
"""


def test_one_value_alone_cannot_be_exchanged_and_that_is_said(database, tmp_path):
    alike = tmp_path / "alike.db"
    alike.write_bytes(database.read_bytes())
    with contextlib.closing(sqlite3.connect(alike)) as conn:
        conn.execute("UPDATE patients SET diagnosis = 'Asthma'")
        conn.commit()
    said: list[str] = []
    assert mix.choose(Site(START, str(alike)), Learnt(), ["all"], seed=28, say=said.append) == []
    assert said == ["NOT MIXED: patients.diagnosis: only one value is shared, and there is nothing to exchange it with. It stays true in the copy."]


def test_a_column_that_honest_people_would_see_changed_is_left_alone(database, tmp_path):
    """This clinic shows the illness in a finished page as well, where nothing says which word is the illness."""
    program = tmp_path / "finished.py"
    program.write_text(FINISHED.format(root=str(Path(clinic.__file__).parent.parent)), encoding="utf-8")
    site, said = Site(f"{sys.executable} -B {program} {{port}} {{data}}", str(database)), []
    learnt = Learner(site, seed=26, say=lambda *_: None).learn()
    assert "/api/record" in learnt.pages
    assert mix.choose(site, learnt, ["all"], seed=27, say=said.append) == [] and "mixed" not in learnt.overrides.values()
    assert any("NOT MIXED: patients.diagnosis: honest visitors would have seen something wrong" in x for x in said)


def test_served_its_owner_reads_and_changes_what_is_really_there(tried, tmp_path):
    site, learnt, *_ = tried
    me, thief = PEOPLE[24], PEOPLE[1]
    new = next(ill for ill in sorted(SHARED) if ill != me["diagnosis"])
    plan, _ = make_twin(Path(site.database), tmp_path / "t", 31, learnt.kinds())
    real = Copy(site, Path(site.database), plan, free_ports(1)[0])
    try:
        with protected(site, learnt.finish(), tmp_path / "t", plan, real=real.url, live=str(real.database), logs=tmp_path) as address:
            def signed_in(p):
                said = httpx.post(f"{address}/api/login", json={"username": p["username"], "password": p["password"]}, trust_env=False, timeout=20)
                return httpx.Client(base_url=address, trust_env=False, timeout=20, headers={"Authorization": "Bearer " + said.json()["token"]})
            with signed_in(me) as mine, signed_in(thief) as theirs:
                assert mine.get("/api/me").json()["diagnosis"] == me["diagnosis"]
                before = theirs.get(f"/api/patients/{me['id']}").json()
                assert mine.post("/api/me", json={"diagnosis": new}).json()["diagnosis"] == new and mine.get("/api/me").json()["diagnosis"] == new
                after = theirs.get(f"/api/patients/{me['id']}").json()
                assert before["full_name"] == after["full_name"] != me["full_name"] and {before["diagnosis"], after["diagnosis"]} <= SHARED and before["diagnosis"] != after["diagnosis"]
        with contextlib.closing(sqlite3.connect(real.database)) as conn:
            assert conn.execute("SELECT diagnosis FROM patients WHERE id = ?", (me["id"],)).fetchone()[0] == new, "the real application has the real word"
    finally:
        real.stop()
