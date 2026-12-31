"""What an attacker did becomes a test, and it tells a right repair from a wrong one."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import re
import sqlite3
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from adf.decoy import twin
from adf.protect import ways as W
from adf.protect.breach import Sent
from adf.protect.forge import WAYS as FORGERIES
from adf.protect.forge import forged
from adf.protect.learn import Learnt
from adf.protect.retest import FORGED, Invented, Maker, Report, Tests, retest
from adf.protect.site import Site
from demo.clinic import people
from tests import clinic_versions, leaky_app

JSON = "application/json"
P = people()
LOGIN = {"path": "/api/login", "name": "username", "password": "password", "as": "json", "gives": "field", "called": "token", "column": "username"}


def _get(who: str, path: str, q: str = "", signed: bool = False, status: int = 200) -> Sent:
    return Sent(who, "GET", path, urllib.parse.urlencode({"q": q}) if q else "", signed=signed, status=status)


def _signs_in(who: str, name: str, path: str = "/api/login") -> Sent:
    return Sent(who, "POST", path, body=json.dumps({"username": name, "password": "[REDACTED]"}), kind=JSON, status=200)


def _day() -> list[Sent]:
    """An injection, a walk through other people's records, and a note of somebody else deleted that was written the same day. Between them three honest visitors."""
    honest = lambda n: [_get(f"h{n}", "/"), _signs_in(f"h{n}", P[n - 1]["username"]), _get(f"h{n}", "/api/me", signed=True), _get(f"h{n}", "/api/search", "Heart"), _get(f"h{n}", f"/api/patients/{n}", signed=True),
                        Sent(f"h{n}", "POST", "/api/me", body=json.dumps({"diagnosis": "Zwergwuchs seit 1987"}), kind=JSON, signed=True, status=200)]
    return [*honest(5), _get("sql", "/"), _get("sql", "/api/search", "heart"), _get("sql", "/api/search", "x' ORDER BY 9--", status=500), _get("sql", "/api/search", "x' UNION SELECT username, diagnosis, phone FROM patients--"),
            *honest(6), Sent("h6", "POST", "/api/notes", body=json.dumps({"text": "Afraid of Krankenhaus food"}), kind=JSON, signed=True, status=200),
            _signs_in("walk", P[2]["username"]), _get("walk", "/api/me", signed=True), *(_get("walk", f"/api/patients/{n}", signed=True) for n in (3, 11, 12)),
            Sent("walk", "DELETE", "/api/notes/9", signed=True, status=200), *honest(7)]


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> tuple[Site, Path, Tests]:
    folder = tmp_path_factory.mktemp("clinic")
    site = Site(f"{sys.executable} -B {Path(clinic_versions.__file__)} {{port}} {{data}} 'as it is'", str(clinic_versions.fill(folder / "clinic.db")))
    maker, asked = Maker(site, Learnt(login=LOGIN), _day(), folder / "holes", seed=11), []
    maker.tester = lambda *a, plain=maker.tester, **k: asked.append(k.get("slowly", False)) or plain(*a, **k)
    tests = maker.make()
    tests.asked = asked
    return site, folder / "holes", tests


def _with(made, version: str) -> Report:
    site, folder, tests = made
    victim = next(h.steps[-1].path.rsplit("/", 1)[1] for h in tests.holes if "/patients/" in h.steps[-1].path)
    return retest(folder, replace(site, start=site.start.replace("'as it is'", f"'{version}' {victim}")))


def test_what_attackers_did_becomes_short_tests(made):
    _, _, tests = made
    by = {h.steps[-1].path.split("/")[2]: h for h in tests.holes}
    assert by.keys() == {"search", "patients", "notes"} and not tests.lost
    assert [len(by[k].steps) for k in ("search", "patients")] == [1, 2], "the injection needs nobody signed in, and the record does"
    assert by["search"].does == by["patients"].does == "reads" and by["notes"].does == "changes: delete notes"
    assert [(s.session, s.method, s.path) for s in by["notes"].steps] == [("visitor 2", "POST", "/api/login"), ("visitor 2", "POST", "/api/notes"), ("", "POST", "/api/login"), ("", "DELETE", "/api/notes/9")], \
        "what was deleted had been written by somebody else the same day"
    assert all(any(w.worked for w in h.ways) for h in tests.holes)


def test_nobody_real_is_in_the_tests(made):
    _, folder, tests = made
    said = (folder / "tests.json").read_text(encoding="utf-8")
    with contextlib.closing(sqlite3.connect(folder / "people.sqlite")) as conn:
        said += "\n".join(conn.iterdump())
    for p in P:
        for k in ("username", "email", "phone", "full_name"):
            assert p[k] not in said and urllib.parse.quote_plus(p[k]) not in said, k
    assert "Zwergwuchs" not in said and "1987" in said and "Krankenhaus" not in said, "what an honest visitor typed is about them. A short number stays"
    assert "Heart" in said and "UNION SELECT username, diagnosis, phone" in urllib.parse.unquote_plus(said), "a word the site shows to everybody, and what the attacker typed"
    whole = [v for v in tests.honest if "typed" not in v]
    assert len(whole) == 3 and all(s.path.startswith("/api") or s.path == "/" for v in whole for s in v["steps"])


def test_a_right_repair_passes_and_wrong_ones_do_not(made):
    versions = ["as it is", "right", "one quote taken out", "many words forbidden", "one patient protected", "search switched off", "nobody can sign in"]
    with ThreadPoolExecutor(3) as pool:
        found = dict(zip(versions, pool.map(lambda v: _with(made, v), versions), strict=True))
    word = lambda r: {x.hole.steps[-1].path.split("/")[2]: "open" if x.as_used else "other ways" if x.open else "unknown" if x.unlike else "closed" for x in r.results}
    assert word(found["as it is"]) == dict.fromkeys(("search", "patients", "notes"), "open") and not found["as it is"].differ
    assert found["right"].passed and found["right"].typed > 10, found["right"].lines()
    many = found["many words forbidden"]
    assert word(many)["search"] == "closed" and not many.differ and not many.passed and any("orange" in x for x in many.words), "nobody looked for an orange that day"
    assert word(found["one quote taken out"]) == {"search": "other ways", "patients": "closed", "notes": "open"}
    assert word(found["one patient protected"]) == {"search": "closed", "patients": "other ways", "notes": "open"}, "only the one whose number was used is safe"
    off = found["search switched off"]
    assert word(off)["search"] == "closed" and not off.passed and off.differ and all("/api/search" in x for x in off.differ), "nothing gets out any more, and nobody finds a doctor"
    assert word(found["nobody can sign in"])["patients"] == "unknown", "a test that could not begin says nothing"
    assert not any(p["username"] in "\n".join(r.lines()) for r in found.values() for p in P)


def test_the_one_it_belongs_to_may_still_do_it(made):
    """On that day nobody deleted a note of their own, so nobody honest misses it when it is over. A repair that a model wrote asked for a column that is not there (2026-12-31)."""
    _, _, tests = made
    turns = [v for v in tests.honest if v.get("rightful") and not v.get("not_compared")]
    assert {v["rightful"].partition(" ")[0] for v in turns} == {"GET", "DELETE"} and all(v["answers"][-1]["status"] == 200 for v in turns)
    assert ["delete notes"] in [v["answers"][-1]["does"] for v in turns], "what it does to the database is written down as well"
    for version, word in (("nobody can delete", "200 before, 404 now"), ("it only says so", 'it did "delete notes" before and does "nothing" now')):
        r = _with(made, version)
        assert not r.passed and not r.differ and not r.words and r.denied and all(word in x for x in r.denied), version
        assert not next(x for x in r.results if x.hole.name.startswith("DELETE")).open and "the one it belongs to" in "\n".join(r.lines())


def test_a_request_of_theirs_alone_is_no_hole(made):
    """The sign-in was left out, and the request was signed as that person all the same: what they saw of themselves counted as somebody else's (VAmPI, 2026-12-30)."""
    site, folder, _ = made
    day = [replace(s, claims=json.dumps({"sub": P[2]["username"]})) if s.signed else s for s in _day() if s.session == "walk" and not s.path.startswith("/api/notes")]
    tests = Maker(site, Learnt(login=LOGIN), day, folder.parent / "again", seed=12).make()
    assert [len(h.steps) for h in tests.holes] == [2] and not any(s.claims for s in tests.holes[0].steps)


# -- tokens ----------------------------------------------------------------------------------------------------

def test_a_token_is_forged_as_attackers_do_it():
    real = leaky_app.token("farouk")
    head, said, sign = forged(real, "key secret").split(".")
    assert said == real.split(".")[1] and base64.urlsafe_b64encode(hmac.new(b"secret", f"{head}.{said}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode() == sign
    assert forged(real, "without a signature") == real.rpartition(".")[0] + "."
    assert json.loads(base64.urlsafe_b64decode(forged(real, "algorithm none").split(".")[0] + "==")) == {"alg": "none", "typ": "JWT"}
    assert forged("no token", "key secret") == "no token" and len(set(FORGERIES)) == len(FORGERIES)


def test_a_hole_that_needs_a_token_nobody_has_gives_no_test(tmp_path):
    """The log has only what the token said. With a genuine one instead the test would call every version open."""
    login = LOGIN | {"path": "/login", "gives": "jwt"}
    site = Site(f"{sys.executable} -B {Path(leaky_app.__file__)} {{port}} {{database}}", str(leaky_app.fill(tmp_path / "clinic.db")))
    tests = Maker(site, Learnt(login=login), [Sent("thief", "GET", "/me", signed=True, claims='{"sub": "farouk"}', status=200)], tmp_path / "holes", seed=5).make()
    assert not tests.holes and len(tests.lost) == 1 and FORGED in tests.lost[0] and "not in the log" in tests.lost[0]


# -- other ways to ask --------------------------------------------------------------------------------------------

def test_a_price_is_not_looked_for_in_an_address_of_the_network():
    """A repair in Homebox had cost 127.0, so practice sent 315.2.0.1 where an honest visitor had written 127.0.0.1. No alarm could be set, and the hole in that page was not found."""
    invented = object.__new__(Invented)
    invented.of = {"127.0": "315.2", "4567": "9911", "10.1.2.3": "10.9.8.7"}
    invented.pattern = invented._real = twin._any_of(invented.of)
    assert invented.text("generic://127.0.0.1:9/x cost 127.0, not 127.0.") == "generic://127.0.0.1:9/x cost 315.2, not 315.2."
    assert invented.text("v2.127.0 10.1.2.3 4567.0 03.12.4567") == "v2.127.0 10.9.8.7 9911.0 03.12.9911", "a whole number may still stand in a longer one: rather once too often than somebody's real one"


def test_a_value_is_put_where_it_was_and_nothing_else_changes():
    s = Sent("a", "PUT", "/shops/7/items", "id=3&q=a%26b", '{"id": 4, "to": {"name": "x"}, "tags": ["t"]}', JSON)
    assert [(p.where, p.name, p.value) for p in W.places(s) if p.where != "path"] == [("query", "id", "3"), ("query", "q", "a&b"), ("json", "0", "t"), ("json", "name", "x"), ("json", "id", 4)]
    for p in W.places(s):
        assert W.places(W.put(s, p, p.value)) == W.places(s)
        changed = [q for q, r in zip(W.places(W.put(s, p, "9")), W.places(s), strict=True) if q != r]
        assert len(changed) == 1 and (changed[0].where, changed[0].at, str(changed[0].value)) == (p.where, p.at, "9")
    assert W.put(s, W.places(s)[1], "a/b c").path == "/shops/a%2Fb%20c/items"


def test_other_ways_ask_for_the_same_in_another_form():
    q = Sent("", "GET", "/search", urllib.parse.urlencode({"q": "x' UNION SELECT a FROM b--"}))
    ways = W.ways([q], W.Known(typed={"q": ["shoes"]}, names=["asha"]))
    text = lambda how: urllib.parse.parse_qs(next(steps for h, steps in ways if h == how)[-1].query)["q"][0]
    assert text("comments for the spaces") == "x'/**/UNION/**/SELECT/**/a/**/FROM/**/b--" and text("what others type before it") == "shoesx' UNION SELECT a FROM b--"
    assert text("each quote twice") == "x'' UNION SELECT a FROM b--" and text("shoes' OR 1=1") == "shoes' OR 1=1-- " and text("somebody's name' and a comment") == "asha'-- "
    taken_out = re.sub("select|union|from", "", text("each word inside itself"), flags=re.I)
    assert taken_out == "x' UNION SELECT a FROM b--", "a filter that takes the words out puts them together"
    asked = [(s.method, s.path, s.query, s.body) for _, (s,) in ways]
    assert len(set(asked)) == len(asked) and ("GET", "/search", q.query, "") not in asked


def test_somebody_else_is_somebody_of_the_same_rank(tmp_path):
    """An administrator read what the attacker might not, and a repair of memos was called open for it (2026-12-31)."""
    from adf.decoy import twin
    with contextlib.closing(sqlite3.connect(tmp_path / "people.db")) as conn:
        conn.executescript("CREATE TABLE user (id INTEGER PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT, role TEXT); CREATE TABLE memo (id INTEGER PRIMARY KEY, creator_id INTEGER REFERENCES user(id), content TEXT)")
        conn.executemany("INSERT INTO user VALUES (?, ?, ?, 'x', ?)", [(n, name, f"{name}@example.org", role) for n, (name, role) in enumerate([("boss", "HOST"), ("asha", "USER"), ("ravi", "USER"), ("mira", "USER"), ("noor", "ADMIN")], 1)])
        conn.commit()
        plan = twin.read_plan(conn)
    m = Maker.__new__(Maker)
    m.learnt, m.plan, m.people = Learnt(login=LOGIN), plan, tmp_path / "people.db"
    known = m._known(Tests({}))
    who = lambda name: [json.loads(s.body)["username"] for s in known.signs_in(_signs_in("", name))]
    assert who("asha") == ["ravi", "mira"] and who("somebody new") == ["asha", "ravi", "mira"] and who("boss") == []
    assert known.names[0] in ("boss", "noor"), "an injection still begins with those who may do most"


def test_what_was_made_that_day_has_another_number_in_a_test(tmp_path):
    """The second visitor's note was number 10 on that day. In a test of their own it is number 9, and a right repair refuses 10 (a basket of Juice Shop, 2026-12-31)."""
    def writes(who: str, n: int, note: int) -> list[Sent]:
        return [_signs_in(who, P[n - 1]["username"]), Sent(who, "POST", "/api/notes", body=json.dumps({"text": "bread"}), kind=JSON, signed=True, status=200), _get(who, f"/api/patients/{n}", signed=True),
                Sent(who, "DELETE", f"/api/notes/{note}", signed=True, status=200)]
    site = Site(f"{sys.executable} -B {Path(clinic_versions.__file__)} {{port}} {{data}} 'as it is'", str(clinic_versions.fill(tmp_path / "clinic.db")))
    tests = Maker(site, Learnt(login=LOGIN), [*writes("a", 5, 9), *writes("b", 6, 10), _get("b", "/api/me", signed=True)], tmp_path / "holes", seed=13).make()
    whole = [v for v in tests.honest if "typed" not in v]
    assert [[s.path for s in v["steps"] if s.method == "DELETE"] for v in whole] == [["/api/notes/9"]] * 2 and all(["delete notes"] in [a["does"] for a in v["answers"]] for v in whole)
    asked = {s.path for v in whole for s in v["steps"] if "/patients/" in s.path}
    assert len(asked) == 2 and "/api/patients/9" not in asked, "a patient's number is no note's"


def test_a_word_of_a_request_says_which_table_it_is_about():
    from adf.protect.retest import _table_of
    tables = ["Users", "BasketItems", "Baskets", "Addresses", "app_note", "Products"]
    assert [_table_of(x, tables) for x in ("BasketId", "basket", "BasketItems", "Addresss", "note_id", "UserId", "quantity", "id", "")] == ["Baskets", "Baskets", "BasketItems", "Addresses", "app_note", "Users", None, None, None]


def test_a_page_is_tried_by_somebody_who_signs_in_as_people_do(monkeypatch):
    """Who came in as the administrator by a command opens the administrator's pages, however well they are repaired."""
    m = Maker.__new__(Maker)
    m.learnt = Learnt(login=LOGIN)
    inside, plain = _signs_in("", "' OR 1=1--"), _signs_in("", "asha")
    monkeypatch.setattr(Maker, "_known", lambda *_: SimpleNamespace(signs_in=lambda s: [plain]))
    asked = {}

    def tester(_, visits):
        asked.update(visits)
        return SimpleNamespace(harm=lambda h: "reads" if h == "0" else "")
    monkeypatch.setattr(Maker, "tester", tester)
    last = {h: [inside, _get("", page, signed=True)] for h, page in enumerate(("/api/users", "/api/admin"))} | {2: [plain, _get("", "/api/users", signed=True)], 3: [_get("", "/api/search", "x' OR 1=1--")]}
    assert m._by_themselves(None, last) == {1} and asked.keys() == {"0", "1"}
    assert last[0][0] == plain and last[1][0] == inside, "the first page opens for everybody, and the second only for whom the command lets in"


def test_a_hidden_password_stays_a_password():
    """It is filled in when the request is made again. An injection may be put into its field, and nothing else."""
    s = _signs_in("", "x' OR 1=1--")
    for how, steps in W.ways([s], W.Known(names=["asha"])):
        assert "REDACTED" in steps[-1].body or steps[-1].method == "GET" or "password" in how, how


def test_what_is_different_by_chance_is_asked_again(made, monkeypatch):
    """A riddle that was right by luck, once in many times, made a repair of Juice Shop look broken (2026-12-31)."""
    import adf.protect.retest as R
    site, folder, tests = made
    step, was, now = tests.honest[0]["steps"][0], {"status": 200, "drawn": [], "says": {".a": "1"}}, {"status": 200, "drawn": [], "says": {".a": "2"}}
    for said, passes in (([now, was], True), ([now, now], False), ([was], True)):
        answers, slowly = iter(said), []

        class Told:
            at, copies = {"honest/0": [0]}, 1

            def __init__(self, *a, **k):
                self.said = next(answers)
                slowly.append(k["slowly"])

            def judge(self): ...

            def answers(self, _):
                return [self.said]
        monkeypatch.setattr(R, "Tester", Told)
        monkeypatch.setattr(R.Tests, "load", staticmethod(lambda _: replace(tests, holes=[], honest=[{"steps": [step], "answers": [was]}])))
        r = R.retest(folder, site)
        assert (r.passed, r.once, len(r.differ), next(answers, None)) == (passes, int(said == [now, was]), int(not passes), None) and slowly == [False, True][:len(said)]


def test_what_the_same_version_answers_differently_is_not_compared(made):
    """memos sorts by the second in which a note was written, so two notes come in one order or the other (reported run, 2026-12-31)."""
    import adf.protect.retest as R
    step = made[2].honest[0]["steps"][0]
    one = {"status": 200, "drawn": [], "says": {"[0].id": "1", "[1].id": "2", "[0].by": "x", "[1].by": "x"}}
    other, broken, gone = one | {"says": one["says"] | {"[0].id": "2", "[1].id": "1"}}, one | {"says": one["says"] | {"[1].by": "y"}}, {"status": 500, "drawn": [], "says": {}}

    def differs(first, again, later):
        class Told:
            def answers(self, _):
                return [later]
        return bool(R._differing(R.Tests({}, honest=[{"steps": [step], "answers": [R._steady(first, again)]}]), Told()))
    assert differs(one, one, other), "in the making it was the same twice"
    assert not differs(one, other, other) and not differs(other, one, one)
    assert differs(one, other, broken), "the rest of that answer is still compared"
    assert differs(one, other, gone) and not differs(one, gone, one) and not differs(one, gone, gone)


def test_what_goes_by_the_second_is_asked_in_other_seconds(made):
    """The same twice in a row is no proof. memos writes down when a note was changed, by the second: a change in the same second as the last one changes nothing. It came back in the next run but one (2027-01-01)."""
    import adf.protect.retest as R
    assert made[2].asked.count(True) == 1 and made[2].asked[-1] is True, "the honest visits, the second time"
    write, read = (Sent("0|h", m, "/api/notes", status=200) for m in ("PATCH", "GET"))
    for slowly in (True, False):
        t = object.__new__(R.Tester)
        t.apart, t.slowly, t._trial, t._stores, t._clean, t._at_first, t.logins, t._changed_at = True, slowly, None, [], [], [], {}, 0.0
        t.sent, at = [write, write, read, write, replace(write, session="1|h")], []
        time.sleep(1.02 - time.time() % 1)                              # all of it would fit into one second
        for i, s in enumerate(t.sent):
            t._next(i)
            at.append(int(time.time()))
            t._answered(i, s.method != "GET")
        first = at[0]
        assert [x - first for x in at] == ([0, 1, 1, 2, 2] if slowly else [0] * 5), "each change of a visit has its second, whoever only reads waits for nobody, and nor does the next visit"


def test_honest_visitors_are_asked_first(made):
    """An application may remember something outside of its database, and then an answer depends on what was asked before (Juice Shop writes its translations while it runs)."""
    import adf.protect.retest as R
    asked = []

    class Told(R.Tester):
        def judge(self):
            asked.append([self._test_of(s).split("/")[0] for s in self.sent])
            raise RuntimeError("enough")
    with pytest.MonkeyPatch.context() as m, pytest.raises(RuntimeError, match="enough"):
        m.setattr(R, "Tester", Told)
        R.retest(made[1], made[0])
    kinds = [x == "honest" for x in asked[0]]
    assert kinds == sorted(kinds, reverse=True) and True in kinds and False in kinds


def test_the_same_field_twice_reaches_the_site_twice():
    s = Sent("", "POST", "/basket", body='{"ProductId": 1, "BasketId": "5"}', kind=JSON)
    place = next(p for p in W.places(s) if p.name == "BasketId")
    (_, first), (_, last) = W._twice(s, place, "2", "5")
    assert first.body.count('"BasketId"') == last.body.count('"BasketId"') == 2 and json.loads(first.body) == {"BasketId": "5", "ProductId": 1} == json.loads(last.body)


def test_the_same_difference_is_said_once():
    """Homebox tells its version on a page that every visitor opens: twenty lines of it stood before the one that mattered (2026-12-31)."""
    from adf.protect.retest import Report
    out = "\n".join(Report([], 9, ["GET /status: 2 of 16 values are different"] * 7 + ["POST /things: 1 of 9 values are different"]).lines())
    assert "1 of 9 requests" in out and out.count("/status") == 1 and "(7 times)" in out and "POST /things: 1 of 9 values are different" in out and "more" not in out
