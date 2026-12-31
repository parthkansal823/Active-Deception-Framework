"""The judge teaches the detector (adf/features/taught.py, adf/protect/teach.py)."""

from __future__ import annotations

import contextlib
import json
import random
import sqlite3
from datetime import UTC, datetime, timedelta

import numpy as np
import pytest

from adf.features.second import SecondExtractor
from adf.features.taught import HARM, TARGETS, Memory, Taught, TaughtExtractor, kind_of
from adf.meter import DualMeter
from adf.protect.breach import Sent
from adf.protect.judge import Verdict
from adf.protect.teach import SECOND, About, first_moved, learn, limit, names_in, save, teach, verdicts_on, visits
from adf.proxy.dialect import Dialect
from adf.schema import Record

NAMES = {"asha", "bela", "chand", "Asha Rao"}
SITE = About(NAMES)
PEOPLE = sorted(NAMES - {"Asha Rao"})
SECOND_ONLY = Dialect(names=True, second=True)


def record(session: str, n: int, method: str, path: str, query: str = "", body: str = "", status: int = 200, in_decoy: bool = False) -> Record:
    import urllib.parse
    at = datetime(2026, 12, 30, tzinfo=UTC) + timedelta(seconds=n)
    return Record.from_dict({"ts": f"{at.isoformat()}#{session}", "session": {"session_id": session, "in_decoy": in_decoy},
                             "request": {"method": method, "path": path, "query": query, "query_params": urllib.parse.parse_qs(query, keep_blank_values=True), "headers": {}, "body": body,
                                         "content_type": "application/json" if body else ""}, "response": {"status": status, "bytes": 10}})


def honest(session: str, rng: random.Random) -> list[Record]:
    me = rng.choice(PEOPLE)
    asks = [("GET", "/", ""), ("GET", "/books", ""), ("GET", f"/users/{me}/orders", ""), ("GET", f"/orders/{rng.randrange(900)}", ""), ("GET", "/books", f"sort=price&page={rng.randrange(9)}")]
    return [record(session, n, *a) for n, a in enumerate(asks)]


def walker(session: str, rng: random.Random, many: int = 6) -> tuple[list[Record], set[int]]:
    """Goes from order to order. Every request looks like one of an honest visitor's, and no answer is an error."""
    asks = [("GET", "/", "")] + [("GET", f"/orders/{rng.randrange(900)}", "") for _ in range(many)]
    return [record(session, n, *a) for n, a in enumerate(asks)], set(range(1, many + 1))


def exporter(session: str, rng: random.Random) -> tuple[list[Record], set[int]]:
    """An address no link leads to. It gives away everybody at once."""
    return [record(session, 0, "GET", "/"), record(session, 1, "GET", "/users/_debug")], {1}


def a_day(seed: int, honest_ones: int = 40, walkers: int = 5, exporters: int = 5):
    rng, records, harmful = random.Random(seed), [], {}
    for i in range(honest_ones):
        records += honest(f"h{i}", rng)
        harmful[f"h{i}"] = set()
    for kind, many in ((walker, walkers), (exporter, exporters)):
        for i in range(many):
            here, at = kind(f"{kind.__name__}{i}", rng)
            records += here
            harmful[f"{kind.__name__}{i}"] = {here[n].ts for n in at}
    return visits(records, harmful, SECOND_ONLY)


@pytest.fixture(scope="module")
def lesson():
    return teach(a_day(1), SITE)


def test_what_the_second_detector_cannot_see_is_learnt_from_the_judge(lesson):
    w = np.array(lesson.weights)
    tomorrow = a_day(2)
    assert not any(first_moved(v, None, None) is not None for v in tomorrow)
    at = {v.session: first_moved(v, lesson.taught, w) for v in tomorrow}
    assert all(at[v.session] is not None for v in tomorrow if v.hostile)
    assert [s for s, n in at.items() if n is not None and s.startswith("h")] == []
    # before the only answer that mattered; and somebody who goes from order to order after two of them, since the first is what everybody does
    assert all(at[f"exporter{i}"] == 1 for i in range(5)) and all(at[f"walker{i}"] <= 3 for i in range(5))
    assert lesson.unseen["as delivered"] == (0, 0) and lesson.unseen["taught"] == (10, 0)


def test_names_and_numbers_are_left_out_of_an_address(lesson):
    taught = lesson.taught
    a, b = (taught.look("GET", f"/users/{who}/orders", "") for who in ("asha", "somebody-new"))
    assert a.form == b.form == "GET /users/*/orders {text}?" and a.target != b.target
    assert taught.look("GET", "/users/_debug", "").route == "GET /users/_debug"
    assert taught.personal == ["GET /orders/*"]
    assert not {"asha", "bela", "chand"} & set(json.dumps(taught.as_dict()).replace('"', " ").split())


def test_a_word_of_the_program_stays_and_a_secret_is_never_kept():
    seen = visits([record("s", n, "POST", "/notes", body=json.dumps({"visibility": v, "password": "hunter2", "title": t}))
                   for n, (v, t) in enumerate([("PRIVATE", "a b"), ("PUBLIC", "c d")])], {"s": set()}, SECOND_ONLY)
    taught, _ = learn(seen, About())
    form = taught.look("POST", "/notes", "", '{"visibility": "PUBLIC", "password": "x", "title": "other"}', "application/json").form
    assert form == "POST /notes ?.password=&.title={text}&.visibility=PUBLIC"
    assert "hunter2" not in json.dumps(taught.as_dict())


@pytest.mark.parametrize(("value", "kind"), [("17", "{n}"), ("-3", "{n}"), ("x' OR '1'='1", "{sql}"), ("O'Brien", "{quote}"), ("5f1d7a84-9d1c-4a7e-8b1a-0c2f6c1f3a55", "{key}"), ("tea", "{text}"), ("", "{text}")])
def test_kinds_of_values(value, kind):
    assert kind_of(value) == kind


def test_whoever_the_second_detector_catches_is_caught_no_later(lesson):
    """Whatever stood in the log, and whatever weights came out."""
    rng, w = random.Random(3), np.array(lesson.weights)
    records, harmful = [], {}
    for i in range(30):
        asks = [("GET", "/orders/1", ""), ("GET", "/books", "q=" + rng.choice(["x%27+OR+1%3D1--", "tea", "x%27+UNION+SELECT+1,2--"])), ("GET", f"/orders/{rng.randrange(9)}", ""), ("GET", "/users/_debug", "")]
        rng.shuffle(asks)
        records += [record(f"s{i}", n, *a) for n, a in enumerate(asks)]
        harmful[f"s{i}"] = set()
    seen = visits(records, harmful, SECOND_ONLY)
    before = [first_moved(v, None, None) for v in seen]
    assert any(n is not None for n in before)
    for weights in (w, np.zeros(2), np.array([5.0, 9.0])):
        after = [first_moved(v, lesson.taught, weights) for v in seen]
        assert all(b is None or a is not None and a <= b for a, b in zip(after, before, strict=True))
    assert min(lesson.weights) >= 0 and min(lesson.taught.harm.values()) > 0


@pytest.mark.parametrize("status", [404, 200])
def test_who_asks_in_vain_teaches_nothing(status):
    """Somebody makes the requests that gave data away look common, by sending them where they give nothing: refused, or answered with an empty list."""
    seen = a_day(4)
    asks = [("/users/_debug", ""), *((f"/orders/{10**6 + n}", "") for n in range(30)), ("/books", "sort=1' OR 1=1--")]
    records = [record(f"p{i}", n, "GET", path, query, status=status) for i in range(60) for n, (path, query) in enumerate(asks)]
    taught, w = learn(seen, SITE)
    for tries in (records, [r for r in records if not r.request.query]):            # with an injection and without
        in_vain = {f"p{i}": {r.ts for r in tries if r.session.session_id == f"p{i}"} for i in range(60)}
        poisoned, v = learn(seen + visits(tries, {s: set() for s in in_vain}, SECOND_ONLY, in_vain if status == 200 else None), SITE)
        assert poisoned.harm.items() >= taught.harm.items() and list(v) == list(w)


def test_blackening_an_address_that_honest_people_use_does_not_make_the_rest_count_less():
    """Three honest visitors open the list of members. Somebody takes data by it again and again, and with a measure of how often, sparing the three made everything else weigh less too."""
    lists = lambda s, n: [record(s, n, "GET", "/members")]
    seen = a_day(4) + visits([r for i in range(3) for r in [*honest(f"m{i}", random.Random(i)), *lists(f"m{i}", 9)]], {f"m{i}": set() for i in range(3)}, SECOND_ONLY)
    taught, w = learn(seen, SITE)
    blackened = [r for i in range(200) for r in lists(f"b{i}", 0)]
    after, v = learn(seen + visits(blackened, {f"b{i}": {blackened[i].ts} for i in range(200)}, SECOND_ONLY), SITE)
    assert "GET /members ?" not in after.harm and after.harm == taught.harm and list(v) == list(w) and w.max() > 0


def test_a_log_full_of_harmless_copies_takes_the_lesson_back_and_no_more():
    """The same where the site answers them with something. Then it is what cleared visitors do, whoever they are."""
    seen = a_day(4, walkers=0)
    poison = [record(f"p{i}", 0, "GET", "/users/_debug") for i in range(400)]
    more = visits(poison, {f"p{i}": set() for i in range(400)}, SECOND_ONLY)
    taught, w = learn(seen + more, SITE)
    assert taught.harm.get("GET /users/_debug ?", 0) < learn(seen, SITE)[0].harm["GET /users/_debug ?"]
    assert (w >= 0).all() and not any(first_moved(v, taught, w) is not None for v in seen + more if not v.hostile)


def test_nobody_the_judge_cleared_is_moved_in_the_log_it_learnt_from():
    for seed in range(5, 9):
        seen = a_day(seed, honest_ones=12)
        taught, w = learn(seen, SITE)
        assert [v.session for v in seen if not v.hostile and first_moved(v, taught, w) is not None] == []


def test_a_visitor_with_a_lot_to_do_is_not_moved_for_it():
    """She has fourteen orders of her own and opens all of them. The weights would move her, so they are made smaller, and not to nothing."""
    seen = a_day(4)
    busy = visits([record("busy", n, "GET", f"/orders/{n}") for n in range(14)], {"busy": set()}, SECOND_ONLY)
    alone, w = learn(seen, SITE)
    assert first_moved(busy[0], alone, w) is not None
    taught, w = learn(seen + busy, SITE)
    assert first_moved(busy[0], taught, w) is None and w.max() > 0


def test_no_weight_ever_speaks_for_a_visitor():
    """Here the honest ones open more than the attackers, and what the data asks for is a weight below 0."""
    records, harmful = [], {}
    for i in range(20):
        records += [record(f"h{i}", n, "GET", f"/orders/{100 * i + n}") for n in range(12)]
        harmful[f"h{i}"] = set()
    for i in range(4):
        here = [record(f"a{i}", n, "GET", f"/orders/{5000 + 2 * i + n}") for n in range(2)]
        records, harmful = records + here, harmful | {f"a{i}": {here[0].ts}}
    taught, w = learn(visits(records, harmful, SECOND_ONLY), SITE)
    assert taught.personal == ["GET /orders/*"] and (w >= 0).all()


def test_what_a_session_has_done_stays_and_the_first_object_is_free():
    memory = Memory()
    assert memory.add((2.0, "a")) == {HARM: 2.0, TARGETS: 0.0}
    assert memory.add((0.5, "a")) == {HARM: 2.0, TARGETS: 0.0}
    assert memory.add((0.0, "b")) == {HARM: 2.0, TARGETS: 1.0}
    assert memory.add((0.0, "")) == {HARM: 2.0, TARGETS: 1.0}


def test_an_injection_makes_no_personal_page_of_a_search_box():
    """The search showed data of others because of what was typed. Searching for many different things is what it is for."""
    here = [record("a", 0, "GET", "/books", "q=x%27+UNION+SELECT+name,2+FROM+people--")]
    seen = visits([*here, *honest("h", random.Random(1))], {"a": {here[0].ts}, "h": set()}, SECOND_ONLY)
    taught, _ = learn(seen, SITE)
    assert taught.personal == [] and list(taught.harm) == ["GET /books ?q={sql}"]


def test_a_day_without_attackers_teaches_nothing():
    lesson = teach(a_day(1, walkers=0, exporters=0), SITE)
    assert lesson.weights == (0.0, 0.0) and "Nothing to learn from" in lesson.lines()[-1]


def test_a_session_that_ended_in_the_decoy_with_nothing_is_no_example():
    records = [record("a", 0, "GET", "/"), record("a", 1, "GET", "/orders/1", in_decoy=True), record("b", 0, "GET", "/"), record("c", 0, "GET", "/")]
    assert [v.session for v in visits(records, {"a": set(), "b": set()}, SECOND_ONLY)] == ["b"]        # and nobody judged c


def test_verdicts_are_found_again_in_the_log():
    sent = [Sent("a", "GET", "/", at="1"), Sent("b", "GET", "/", at="2"), Sent("a", "GET", "/x", at="3")]
    assert verdicts_on(sent, [Verdict("a", 2, [], of_others=[1]), Verdict("b", 1, [])]) == {"a": {"3"}, "b": set()}


def test_names_come_from_every_table(tmp_path):
    with sqlite3.connect(tmp_path / "a.db") as conn:
        conn.executescript("CREATE TABLE people (id INTEGER, name TEXT); INSERT INTO people VALUES (1, 'asha'), (2, NULL), (3, 'x'); CREATE TABLE books (title); INSERT INTO books VALUES ('The Tea'), (7);")
    assert names_in(tmp_path / "a.db") == {"asha", "The Tea"}


def test_the_live_detector_says_the_same_as_the_lesson(lesson, tmp_path):
    """The file is loaded by the proxy as a meter, and scores as learnt; without evidence as the second does."""
    save(lesson, tmp_path / "taught.json")
    meter, second = DualMeter.load(tmp_path / "taught.json"), DualMeter.load(SECOND)
    dialect = Dialect(names=True, second=True, taught=Taught.load(tmp_path / "taught.json"))
    assert isinstance(dialect.extractor(), TaughtExtractor) and type(SECOND_ONLY.extractor()) is SecondExtractor and not dialect.extractor()._dead_links
    w, seen = np.array(lesson.weights), a_day(2, honest_ones=8)
    for v in seen:
        measure, plain, at = dialect.extractor(), SECOND_ONLY.extractor(), None
        for n, r in enumerate(v.records):
            vector, before = measure.observe(dialect.for_meter(r)), plain.observe(SECOND_ONLY.for_meter(r))
            z = meter.malice.logit(np.array([vector[f] for f in meter.malice.feature_names]))
            z2 = second.malice.logit(np.array([before[f] for f in second.malice.feature_names]))
            assert z >= z2 - 1e-9 and {k: x for k, x in vector.items() if k not in (HARM, TARGETS)} == {k: x for k, x in before.items() if k not in (HARM, TARGETS)}
            if at is None and z > limit():
                at = n
            assert not hasattr(r, "evidence")                   # the log keeps the request as it was
        assert at == first_moved(v, lesson.taught, w)


def test_the_proxy_takes_the_taught_detector_and_refuses_to_start_without_it(lesson, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import adf.config
    from adf.proxy.proxy import create_app
    save(lesson, tmp_path / "taught.json")
    monkeypatch.setenv("ADF_APPLICATION__METER", "taught")
    monkeypatch.setenv("ADF_LOGGING__LOG_DIR", str(tmp_path))
    monkeypatch.setenv("ADF_MODE", "b4_full")
    for path, works in ((str(tmp_path / "taught.json"), True), (str(tmp_path / "no.json"), False), ("", False)):
        monkeypatch.setenv("ADF_APPLICATION__TAUGHT", path)
        monkeypatch.setattr(adf.config, "_SYSTEM", None)
        app = create_app()
        if not works:
            with pytest.raises(FileNotFoundError), TestClient(app):
                pass
            continue
        with TestClient(app):
            assert isinstance(app.state.proxy.dialect.extractor(), TaughtExtractor)
            assert app.state.proxy.meter.malice.weights[0] == lesson.weights[0]
    monkeypatch.setattr(adf.config, "_SYSTEM", None)


# -- what one day does not show (docs/SEM8_PLAN.md, H: found by leaving out each honest kind of visitor) -------------------

def reader(session: str, rng: random.Random, many: int) -> list[Record]:
    """Signed in and opens what is their own: so many files, where nobody cleared was on the day the detector learnt from."""
    return [record(session, n, "GET", p) for n, p in enumerate(["/", *(f"/files/{rng.randrange(900)}" for _ in range(many))])]


def with_file_thieves(seed: int):
    rng, records, harmful = random.Random(seed), [], {}
    for i in range(5):
        here = [record(f"files{i}", 0, "GET", "/"), *(record(f"files{i}", n, "GET", f"/files/{rng.randrange(900)}") for n in range(1, 9))]
        records += here
        harmful[f"files{i}"] = {r.ts for r in here[1:]}
    return a_day(seed) + visits(records, harmful, SECOND_ONLY)


@pytest.mark.parametrize("own", [2, 4])
def test_somebody_who_opens_their_own_things_is_not_moved_for_being_the_first_who_does(own):
    """The thieves were the only ones at /files on that day. Then its first honest visitor was moved at the first file."""
    taught, w = learn(with_file_thieves(3), About(NAMES, own=own))
    assert "GET /files/* {n}?" not in taught.harm and "GET /files/*" in taught.personal
    here, = visits(reader("anna", random.Random(5), own), {"anna": set()}, SECOND_ONLY)
    assert first_moved(here, taught, w) is None
    thief, = visits(reader("eve", random.Random(6), 12), {"eve": set()}, SECOND_ONLY)
    assert own < first_moved(thief, taught, w) <= 2 * own + 1, "somebody who opens many is moved all the same"


def test_a_way_of_asking_counts_where_cleared_visitors_have_been_and_never_asked_so():
    records = [record(f"all{i}", n, "GET", *a) for i in range(4) for n, a in enumerate([("/",), ("/users/asha/orders", "show=everything&of=77")])]
    harmful = {f"all{i}": {records[2 * i + 1].ts} for i in range(4)}
    taught, w = learn(a_day(1) + visits(records, harmful, SECOND_ONLY), SITE)
    form, = (f for f in taught.harm if f.startswith("GET /users/*/orders"))
    assert "show=" in form and taught.harm[form] == 4 and all(first_moved(v, taught, w) == 1 for v in visits(records, harmful, SECOND_ONLY))


def test_how_much_is_somebody_s_own_is_read_from_the_database(tmp_path):
    from adf.protect.learn import Learnt
    from adf.protect.teach import about
    path = tmp_path / "shop.db"
    with contextlib.closing(sqlite3.connect(path)) as conn:
        conn.executescript("CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, email TEXT, password TEXT); CREATE TABLE notes (id INTEGER PRIMARY KEY, person INTEGER REFERENCES people(id), said TEXT);")
        for i in range(1, 21):
            conn.execute("INSERT INTO people VALUES (?, ?, ?, ?)", (i, f"Person {i}", f"p{i}@shop.example", f"{i:064x}"))
            conn.executemany("INSERT INTO notes (person, said) VALUES (?, ?)", [(i, f"note {i} {k}") for k in range(300 if i == 20 else i % 6)])
        conn.commit()
    known = about(Learnt(pages={"/api/notes/{id}": {}}), path)
    assert known.own == 5 and known.words == {"api", "notes"} and "Person 7" in known.names, "one person with 300 notes does not open the door to everybody"
