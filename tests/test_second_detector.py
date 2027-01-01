"""The second detector: it asks a parser, filler and good signs do not help an attacker, and the first one is left as it was."""

from __future__ import annotations

import json
import time
import urllib.parse
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import adf.config
from adf.features import ALL_FEATURES, MALICE_FEATURES
from adf.features.second import SecondExtractor, typed_values
from adf.meter import DualMeter
from adf.config import costs
from adf.meter.sql_shape import breaks, injects
from adf.proxy.dialect import ALL_SWITCHES, SWITCHES, Dialect
from adf.proxy.proxy import METERS, create_app
from adf.schema import Record
from tools import train_second
from tools.attack_traffic import SQLI_PAYLOADS
from tools.foreign_inputs import inputs

HONEST = ["O'Brien", "o'saft", "Please select one of the dates from the list and order by Friday", "1950 or 1960", "rock 'n' roll", "it's 5 o'clock; don't drop the table from the union",
          "5' 11\"", "Q&A (part 2)", "https://portal.example.test/files/list?folder=a&year=2026#top", "2026-03-04;Travel;Lisbon;120.50;approved", "name = value", "C:\\Users\\me", "50% off -- today only", "", "'"]


@pytest.mark.parametrize("text", HONEST)
def test_what_people_type_is_not_sql(text):
    assert not injects(text)


@pytest.mark.parametrize("payload", [p for kind in SQLI_PAYLOADS.values() for p in kind if len(p) > 1])
def test_every_injection_that_is_sql_is_seen_with_any_amount_of_filler(payload):
    assert injects(payload) and injects(payload.replace(" ", "/**/")) and injects(payload.swapcase())
    assert injects(payload.replace(" ", f" /*{'x ' * 6000}*/ ", 1))


def test_nothing_that_is_typed_is_run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert injects("x'; ATTACH DATABASE 'stolen.db' AS s; --") and injects("1; VACUUM INTO 'copy.db'")
    assert not list(tmp_path.iterdir())


def test_no_sign_of_an_attack_speaks_for_the_visitor():
    second, first = (DualMeter.load(METERS[k]) for k in ("second", "first"))
    assert (second.malice.weights >= 0).all() and (first.malice.weights < 0).any()
    assert second.automation.to_dict() == first.automation.to_dict()
    zero = dict.fromkeys(ALL_FEATURES, 0.0)
    was = second.score(zero).malice
    for f in MALICE_FEATURES:
        assert second.score(zero | {f: 400.0}).malice >= was, f
    assert was < 0.5 < second.score(zero | {"mal_db_keyword_hits": 1.0, "mal_db_keyword_any": 1.0}).malice


def _record(path="/search", **request) -> Record:
    r = Record(source="proxy")
    r.request.method, r.request.path = "GET", path
    for k, v in request.items():
        setattr(r.request, k, v)
    return r


@pytest.mark.parametrize("asked", [
    [("/robots.txt", {}, 404)], [("/", {}, 200), ("/me", {}, 401), ("/books/A book nobody has", {}, 401)], [("/search", {"query_params": {"q": ["nothing found"]}}, 404)] * 4,
    [("/books", {"method": "POST", "body": "Without a secret", "content_type": "application/json"}, 400)] * 3, [("/books", {}, 500)], [("/login", {"method": "POST", "body": "username=ravi"}, 401)] * 3])
def test_an_error_that_the_visitor_did_not_cause_moves_nobody(asked):
    """In front of VAmPI, 12 of 26 honest visitors were moved for one 400, 401 or 404: the portal has hardly any, and the weight was fitted there."""
    meter, measure, table = DualMeter.load(METERS["second"]), SecondExtractor(), costs()
    for path, request, status in asked:
        record = _record(path, **request)
        record.response.status = status
        p = meter.score(measure.observe(record)).malice
    assert table.expected_cost("divert", p) >= table.expected_cost("pass", p), p


def test_an_error_after_a_broken_quote_counts():
    assert breaks("policy'") and breaks('a"b') and breaks("%27") and breaks("x\\") and not breaks("it''s") and not breaks("1 or 1")
    record = _record(query_params={"q": ["policy'"]})
    record.response.status = 500
    assert SecondExtractor().observe(record)["mal_error_ratio"] == 1.0
    record.response.status = 200
    assert SecondExtractor().observe(record)["mal_error_ratio"] == 0.0
    code = _record("/otp", method="POST", body="code=1234")
    code.response.status = 401
    assert SecondExtractor().observe(code)["mal_error_ratio"] == 1.0, "a guessed code"


def test_one_dead_link_is_nothing_and_one_number_after_the_other_is():
    measure, seen = SecondExtractor(), []
    for path, status in (("/records/4", 200), ("/records/13", 404), ("/records/13", 404), ("/profile/13", 404), ("/records/17", 404), ("/records/21", 403), ("/records/5", 200)):
        record = _record(path)
        record.response.status = status
        seen.append(measure.observe(record)["mal_param_mutation"])
    assert seen == [0, 0, 0, 0, 1, 2, 2]


def test_a_dead_link_with_two_numbers_is_one_try():
    """On a real shop 25 of 7,342 visits with a browser would have been moved on its first day, nearly all for this."""
    asked = [("/product/25837/53118/a-harmonica", {}, 404), ("/image/7", {}, 403), ("/image/8", {}, 502), ("/search", {"query_params": {"page": ["6"]}}, 404), ("/product/25837/53118/a-harmonica", {}, 404)]
    seen = {}
    for dead_links in (False, True):
        measure = Dialect(second=True, dead_links=dead_links).extractor()
        for path, request, status in asked:
            record = _record(path, **request)
            record.response.status = status
            seen[dead_links] = measure.observe(record)["mal_param_mutation"]
        for number in (31, 32):                     # and whoever goes through them is still seen
            record = _record(f"/product/{number}/1/x")
            record.response.status = 404
            seen[dead_links, number] = measure.observe(record)["mal_param_mutation"]
    assert seen[False] == 4 and seen[True] == 0 and (seen[True, 31], seen[True, 32]) == (1, 2)


def test_who_is_refused_more_of_what_the_shop_has_shown_him_goes_through_nothing():
    """Recorded by others: an honest visitor of Juice Shop wanted more of two things in the basket, "only up to 5" and "out of stock", and would have been moved (tools/recorded_eval.py)."""
    basket = [("GET", 11, 200), ("PUT", 11, 200), ("PUT", 11, 400), ("GET", 13, 304), ("PUT", 13, 400)]
    guesses = [("GET", 31, 404), ("GET", 32, 403), ("DELETE", 33, 401)]
    for dead_links in (False, True):
        for answered_numbers in (False, True):
            measure, seen = Dialect(second=True, dead_links=dead_links, answered_numbers=answered_numbers).extractor(), []
            for method, number, status in basket + guesses:
                record = _record(f"/api/items/{number}", method=method)
                record.response.status = status
                seen.append(measure.observe(record)["mal_param_mutation"])
            assert seen == ([0, 0, 0, 0, 0, 0, 1, 2] if answered_numbers else [0, 0, 0, 0, 1, 2, 3, 4]), (dead_links, answered_numbers)


@pytest.mark.parametrize("asked, before, now", [
    (["/2018/03/06/cheap-pills/", "/2018/04/09/billigt-online", "/2017/12/10/best-offer/a/b"], 2, 0), (["/uploads/2019/10/one.jpg", "/uploads/2020/06/two.jpg", "/uploads/2023/08/three.jpg"], 2, 0),
    (["/orders/7", "/orders/8", "/orders/9"], 2, 2), (["/orders/7/lines", "/orders/8/lines"], 1, 1), (["/?author=1", "/?author=2", "/?author=3"], 2, 2), (["/2019/wp-login.php", "/2020/wp-login.php"], 1, 1),
    (["/orders/7", "/orders/8/lines", "/orders/9/print"], 2, 0), (["/a/7?x=a", "/a/8?x=b", "/a/9?y=c"], 2, 2)])
def test_dead_links_with_dates_in_them_are_no_numbers_gone_through(asked, before, now):
    """29 of 100 visits that would have been moved on a public site were search engines at links to pages that somebody else had once put there, and 5 were people at a page whose pictures are gone."""
    for same_address, wanted in ((False, before), (True, now)):
        measure = Dialect(second=True, dead_links=True, same_address=same_address).extractor()
        for one in asked:
            path, _, query = one.partition("?")
            record = _record(path, query_params={k: [v] for k, _, v in [query.partition("=")] if k})
            record.response.status = 404
            tried = measure.observe(record)["mal_param_mutation"]
        assert tried == wanted, (same_address, asked)


def test_an_answer_about_one_thing_says_nothing_about_another_with_the_same_number():
    measure = Dialect(second=True, dead_links=True, answered_numbers=True).extractor()
    for path, status in (("/products/5", 200), ("/products/6", 200), ("/users/5", 403), ("/users/6", 500)):
        record = _record(path)
        record.response.status = status
        seen = measure.observe(record)["mal_param_mutation"]
    assert seen == 1


def test_json_is_read_as_values_even_if_nobody_knows_where_people_log_in():
    """Its own quotes looked as if somebody had broken out of one, and then the first error moved an honest visitor."""
    record = _record("/api/basket", method="POST", body='{"product": 27, "note": "for my brother"}', content_type="application/json")
    record.response.status = 400
    for dialect in (Dialect(second=True), Dialect(second=True, login_path="/signin")):
        assert dialect.extractor().observe(dialect.for_meter(record))["mal_error_ratio"] == 0.0
    assert Dialect(within=True).for_meter(record).request.body == record.request.body, "the first detector sees what it always saw"


@pytest.mark.parametrize("typed", ["'||DBMS_PIPE.RECEIVE_MESSAGE(CHR(98)||CHR(98),15)||'", "0'XOR(if(now()=sysdate(),sleep(15),0))XOR'Z", "if(now()=sysdate(),sleep(15),0)", "1 waitfor delay '0:0:15' -- ",
                                   "0\"XOR(if(now()=sysdate(),sleep(15),0))XOR\"Z", "updatexml(1,concat(0x7e,user()),1)"])
def test_four_ways_of_writing_it_that_a_real_server_got(typed):
    assert not injects(typed) and injects(typed, True)


@pytest.mark.parametrize("typed", ["if (you) can, call me", "sleep (8 hours) is good", "update.me (please)", "Please waitfor delay '0:0:5' in SQL", "\"NAND\" xor \"NOR\"", "Rock 'n' Roll xor 'Jazz'", "admin!@#",
                                   "benchmark (2019) results", "5' or 6' tall", "O'Brien xor O'Neill"])
def test_and_that_nobody_writes_by_chance(typed):
    assert not injects(typed, True)


def test_every_field_means_names_and_the_whole_login_form_but_the_password():
    bad = "-1' OR 5*5=25 -- "
    asked = {"in a name": urllib.parse.urlencode({"log": "admin", "pwd": "x", bad: ""}), "in another field": urllib.parse.urlencode({"log": "admin", "pwd": "x", "redirect_to": bad}),
             "in the password": urllib.parse.urlencode({"log": "admin", "pwd": bad}), "nowhere": urllib.parse.urlencode({"log": "admin", "pwd": "it's 1!", "redirect_to": "/me"})}
    seen = {}
    for every_field in (False, True):
        dialect = Dialect("/wp-login.php", "log", names=True, second=True, every_field=every_field)
        for where, body in asked.items():
            record = dialect.for_meter(_record("/wp-login.php", method="POST", body=body))
            seen[every_field, where] = dialect.extractor().observe(record)["mal_db_keyword_hits"]
    assert not any(seen[False, where] for where in asked)
    assert [seen[True, where] for where in asked] == [1, 1, 0, 0]
    body = json.dumps({"log": "admin", "pwd": bad, "device": {"name": bad}})
    dialect = Dialect("/signin", "log", second=True, every_field=True)
    assert dialect.extractor().observe(dialect.for_meter(_record("/signin", method="POST", body=body, content_type="application/json")))["mal_db_keyword_hits"] == 1


def test_the_features_keep_their_names_and_the_dialect_keeps_the_values_apart():
    assert isinstance(Dialect(second=True).extractor(), SecondExtractor) and not isinstance(Dialect(within=True).extractor(), SecondExtractor)
    assert set(SecondExtractor().observe(_record())) == set(ALL_FEATURES)
    body = json.dumps({"a": "it's", "b": "x' OR '1'='1"})
    seen = Dialect(second=True, login_path="/signin").for_meter(_record("/api/notes", method="POST", body=body, content_type="application/json"))
    assert "x' OR '1'='1" in typed_values(seen) and "it's" in typed_values(seen)


def test_the_traffic_it_is_measured_with_was_not_used_to_fit_it():
    source = Path(train_second.__file__).read_text(encoding="utf-8")
    assert "round2" not in source.replace("Round 2", "") and train_second.SEED == 700_000


def test_the_half_kept_aside_shares_no_file_and_no_line_with_the_other(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    for i in range(12):
        (data / f"sqli-{i}.txt").write_text(f"# said\n{i}%27+OR+1\n", encoding="utf-8")
    (data / "false_positives.txt").write_text("\n".join(f"line+{i}" for i in range(40)), encoding="utf-8")
    ours, theirs = inputs(tmp_path, False), inputs(tmp_path, True)
    assert ours.keys() & theirs.keys() == {"false_positives.txt"} and len(ours) + len(theirs) == 14
    assert not set(ours["false_positives.txt"]) & set(theirs["false_positives.txt"]) and "0' OR 1" in str({**ours, **theirs})


# -- ways to hide (docs/DECISIONS.md, 2027-01-01) ----------------------------------

@pytest.mark.parametrize("times", [1, 5, 600, 3000])
def test_percent_signs_over_and_over_hide_nothing_and_nothing_beside_them(times):
    """At 500 times Python gave up, and with it the look at the whole request."""
    again = "1%" + "25" * times
    assert not injects(again) and injects(again + "27 OR 1=1 --") and injects("1%u0027 OR 1=1 --") and injects("1\\u0027 OR 1=1 --")
    seen = SecondExtractor().observe(_record("/search", query_params={"a": [again], "q": ["' OR 1=1 --"]}))
    assert seen["mal_db_keyword_any"] == 1.0


@pytest.mark.parametrize("filler", ["#" * 40000 + "\n", "-" * 40000 + "\n", "/*!" * 13000, "/* a" * 10000, "/*!*/" * 8000, "(" * 40000, "it's " * 8000, "%25" * 13000, "[" * 40000, "&a=1'" * 8000], ids=lambda x: ascii(x[:9]))
def test_no_filler_keeps_it_busy(filler):
    """The first of them took 42 seconds, in which the proxy answered nobody. Nine seconds is a slow computer, not a slow reader."""
    began = time.perf_counter()
    for value in ("1'" + filler, "1 " + filler):
        for how in ({}, {"wide": True}, {"wide": True, "anywhere": True}):
            injects(value, **how)
    assert time.perf_counter() - began < 9


@pytest.mark.parametrize("value", ["WORDS' OR 1=1 --", "' OR 1=1 -- WORDS", "' OR 'xWORDS'='y' OR '1'='1", "1 OR 'WORDS'<>'b'", "' OR 1=1 /*WORDS*/ --", "' /*WORDS*/ OR 1=1 --"])
def test_a_long_text_hides_nothing(value):
    assert injects(value.replace("WORDS", "blue pots and a tea " * 15000)) and not injects("It's a blue pot, isn't it? " * 15000)


@pytest.mark.parametrize("typed", [
    "name AND (SELECT 1340 FROM (SELECT(SLEEP(6)))ULQV)", "pay WHERE 1=1 UNION SELECT 1,2,CONCAT(md5(9)),4#_", "title,(select(sleep(6))),ID", "+or+sleep(if(1=1,6,0))+)--+-".replace("+", " "), "desc)a union select updatexml(1,2,1)#;",
    "order=1&column=(SELECT (CASE WHEN (4=4) THEN 0x63 ELSE (SELECT 7 UNION SELECT 8) END))&page=1", "ids[0,updatexml(0,concat(0xa,user()),0)]", "size AND 8=3", "name;SELECT PG_SLEEP(5)--", "colour UNION ALL SELECT NULL,NULL#", "version()",
    "21 update Content set Title=cast(Title as varchar(8000))", "x'declare @s varchar(8000);set @s=cast(0x6578 as varchar(max));exec(@s)--", "7 insert into users (name) values ('x')", "x' delete from users where id=1", "name AND/**/(SELECT/**/1/**/FROM/**/t)"])
def test_sql_where_a_name_belongs(typed):
    assert injects(typed, True, True) and not injects(typed, True)


@pytest.mark.parametrize("typed", [
    "the trade union select committee", "Western Union (select countries)", "Please select one of the dates (or two) from the list", "red and blue", "size 8 and 3", "a union of select people", "sleep (8 hours) is good",
    "self.version(), name()", "update your list and set a date", "21 update my address, please", "7 insert into the box", "drop table tennis", "5 delete from list", "['name', \"it's\"]", 'Next: <a href="#Long-documents" rel="next">Long documents</a>, x',
    "R&D and Q&A = fun", "1 or 2 benchmark(s)", "order by 2 or by 3", "Execute the plan; declare victory", "10 and 20 = 30?", "SELECT the best (one) from many"])
def test_and_english_where_a_name_belongs(typed):
    assert not injects(typed, True, True)


def test_sql_anywhere_is_a_switch_and_looks_at_every_field():
    named = _record("/list", query_params={"listing[or sleep(if(1=1,6,0)))-- ][1]": ["x"], "sort": ["name AND (SELECT 1 FROM (SELECT(SLEEP(6)))a)"]})
    assert SecondExtractor(every_field=True).observe(named)["mal_db_keyword_any"] == 0.0
    assert SecondExtractor(sql_anywhere=True).observe(named)["mal_db_keyword_any"] == 1.0
    assert Dialect(second=True, sql_anywhere=True).extractor().observe(named)["mal_db_keyword_any"] == 1.0


def _asked_in_turn(dialect: Dialect, asked: list[dict], path="/list", status=200) -> list[float]:
    measure, out = dialect.extractor(), []
    for given in asked:
        record = _record(path, query_params={k: [v] for k, v in given.items()})
        record.response.status = status
        out.append(measure.observe(dialect.for_meter(record))["mal_db_keyword_any"])
    return out


PLAIN = {"do": "list", "code": "X1", "year": "2018"}


@pytest.mark.parametrize("end", ["'", '"', "'A=0", "\\", "'\"(", "1'1", "<x>", "' ,", "`"])
def test_the_same_odd_end_behind_one_field_after_the_other_is_a_search_for_a_hole(end):
    """A scanner did this to the student information system of a university. All was answered with 200, and nothing of it is SQL."""
    asked = [PLAIN, *(PLAIN | {k: PLAIN[k] + end} for k in PLAIN)]
    assert _asked_in_turn(Dialect(names=True, second=True), asked) == [0, 0, 0, 0]
    assert _asked_in_turn(Dialect(names=True, second=True, same_tail=True), asked) == [0, 0, 0, 1]


@pytest.mark.parametrize("asked", [
    [PLAIN | {k: PLAIN[k] + "'A=0" for k in PLAIN}] * 3,                                                            # all at once is no search: a form with three widths in inches
    [{"width": '5"', "height": '7"', "depth": '10"'}] * 4,
    [{"q": f'{n}"'} for n in (32, 43, 50, 55, 65)],                                                                 # one field
    [{"q": "levi's 501"}, {"text": "levi's 501"}, {"search": "levi's 501"}, {"again": "levi's 501"}],                # one thing in many places
    [{"first": "Nora O'Brien"}, {"second": "Sean O'Brien"}, {"child": "Ada O'Brien"}, {"doctor": "Lee O'Brien"}],    # a family
    [{"a": "rock 'n' roll"}, {"b": "drum 'n bass"}, {"c": "the boys' room"}, {"d": "5' 11\""}]])
def test_what_people_write_in_several_fields_is_no_search_for_a_hole(asked):
    assert not any(_asked_in_turn(Dialect(second=True, same_tail=True), asked))


def test_the_same_end_is_seen_in_forms_and_paths_and_with_other_letters_in_it():
    dialect = Dialect(names=True, second=True, same_tail=True)
    measure, seen = dialect.extractor(), []
    for path, kind, body in (("/a'A=0", "", ""), ("/b", "application/json", json.dumps({"x": "1", "y": "two'B=7"})), ("/c", "application/x-www-form-urlencoded", "k=z'C=12&l=1")):
        seen.append(measure.observe(dialect.for_meter(_record(path, method="POST" if body else "GET", content_type=kind, body=body)))["mal_db_keyword_any"])
    assert seen == [0, 0, 1]


def test_nobody_can_fill_the_memory_or_the_time_with_ends():
    dialect = Dialect(names=True, second=True, same_tail=True)
    measure = dialect.extractor()
    began = time.perf_counter()
    for i in range(8):
        measure.observe(dialect.for_meter(_record("/x", query_params={f"n{j}": ["v'" + "'" * (i * 40 + j % 30) + "(" * (j % 7)] for j in range(400)})))
    assert time.perf_counter() - began < 15 and len(measure._ends._seen) <= 60


def test_one_name_turns_on_the_detector_with_all_its_switches(tmp_path, monkeypatch):
    """Nobody should have to know seven switches. Each can still be turned on alone, beside any of the names."""
    def dialect(meter="first", **more):
        for k in ALL_SWITCHES:
            monkeypatch.setenv(f"ADF_APPLICATION__{k.upper()}", more.get(k, "false"))
        for k, v in {"ADF_APPLICATION__METER": meter, "ADF_LOGGING__LOG_DIR": str(tmp_path), "ADF_MODE": "b4_full"}.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setattr(adf.config, "_SYSTEM", None)
        with TestClient(app := create_app()):
            assert app.state.proxy.meter is not None
            return app.state.proxy.dialect
    on = lambda d: {s for s in ALL_SWITCHES if getattr(d, s)}
    assert [len(x) for x in SWITCHES.values()] == list(range(len(ALL_SWITCHES) + 1))
    assert not dialect().second and on(dialect()) == set()
    for name, switches in SWITCHES.items():
        assert dialect(name).second and on(dialect(name)) == set(switches)
    assert on(dialect("second", same_tail="true")) == {"same_tail"} and on(dialect("repaired", same_tail="true")) == {"dead_links", "same_tail"}
    with pytest.raises(ValueError, match="watchful"):
        dialect("watchfull")


def _errors(asked: list[tuple[str, int]], **more) -> list[bool]:
    """For each of these addresses in turn: has anything counted so far as an error that was caused by what somebody typed?"""
    dialect = Dialect(names=True, second=True, same_address=True, **more)
    measure, out = dialect.extractor(), []
    for path, status in asked:
        path, _, query = path.partition("?")
        record = _record(path, query_params={k: [v] for k, _, v in (q.partition("=") for q in query.split("&") if q)})
        record.response.status = status
        out.append(measure.observe(dialect.for_meter(record))["mal_error_ratio"] > 0)
    return out


@pytest.mark.parametrize("asked", [
    ["/p7/what-did-jessie's-dad-do-to-her-in-gerald's-game"], ["/p7/the-wizard\u2019s-challenge", "/p7/garvin's-funeral-announcements", "/p7/mother%27s-day"],
    ["/forum/10.php?id=0af8cf-Don't-Do-Sadness-/-Blue-Wind"] * 2])
def test_a_dead_link_with_an_apostrophe_is_a_dead_link(asked):
    """Search engines on a public site followed links that somebody had put there years ago, and were moved at the first one that had an apostrophe."""
    assert any(_errors([(a, 404) for a in asked])) and not any(_errors([(a, 404) for a in asked], dead_apostrophes=True))
    assert not any(_errors([(a, 410) for a in asked], dead_apostrophes=True))


@pytest.mark.parametrize("path", ["/item/7'", "/item/'a", "/list?code=X1'", "/cgi-bin/user?name=';id;'", "/a/jessie's-dad?x=1'", '/x"y', "/jessie's\\", "/helprequest?url=')\" onerror=\"confirm('x')\"", "/5'10"])
def test_any_other_quote_counts_at_the_first_request(path):
    """On another public site 73 of 242 attackers sent one request and no second one, each with a quote in it and for a page that was not there. To let the first one go would be to let them all go."""
    assert _errors([(path, 404)]) == _errors([(path, 404)], dead_apostrophes=True) == [True]


def test_an_apostrophe_counts_if_the_application_stumbled():
    for status in (400, 403, 500):
        assert _errors([("/search?q=jessie's+dad's", status)], dead_apostrophes=True) == [True]


def test_an_injection_is_one_whether_or_not_the_page_is_there():
    for typed in ("7' OR '1'='1", "7' UNION SELECT 1,2-- -", "jessie' OR 'a'='a"):
        record = _record("/item/" + typed)
        record.response.status = 404
        assert Dialect(second=True, dead_apostrophes=True).extractor().observe(record)["mal_db_keyword_any"] == 1.0


def test_what_reads_a_day_back_looks_as_the_proxy_did():
    """`teach` measures each visit again. With a switch forgotten there it would learn from another detector than the one that stood in front."""
    import inspect

    from adf.features.taught import TaughtExtractor
    assert set(inspect.signature(SecondExtractor.__init__).parameters) - {"self"} == set(ALL_SWITCHES)
    for extractor in (SecondExtractor, TaughtExtractor):
        assert extractor(**dict.fromkeys(ALL_SWITCHES, True))._dead_apostrophes and not extractor()._dead_apostrophes
