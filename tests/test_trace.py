"""A file with data was found somewhere. Whose is it, is it real, and which visitor had it?"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import sqlite3
import sys
import urllib.parse
from pathlib import Path

import pytest

from adf.protect import __main__ as command
from adf.protect.breach import from_log
from adf.protect.learn import Learnt, make_twin
from adf.protect.site import Site
from adf.protect.trace import Known, Trace, Visitor, look, pieces_in, read_leak, remember, settle, visitors
from tests import leaky_app
from tests.test_day import _line
from tests.test_judge import LOGIN


@pytest.fixture(scope="module")
def clinic(tmp_path_factory) -> dict:
    """Three thieves: `few` took the addresses of three people, `all` those of everybody, `phones` the numbers of the last three. And honest visitors."""
    folder = tmp_path_factory.mktemp("trace")
    site = Site(f"{sys.executable} -B {Path(leaky_app.__file__)} {{port}} {{database}}", str(leaky_app.fill(folder / "clinic.db")))
    learnt = Learnt(login=LOGIN)
    site.save(folder / "site.json"), learnt.save(folder / "learnt.json")
    ask = lambda q: urllib.parse.urlencode({"q": q})
    take = lambda what: ask(f"zz' UNION SELECT id, {what} -- ")
    sign_in = json.dumps({"username": "farouk", "password": "[REDACTED]"})
    log = [("own", "POST", "/login", "", sign_in), ("own", "GET", "/me", "", "", True), ("few", "GET", "/search", take("email FROM users WHERE id < 4")), ("all", "GET", "/search", take("email FROM users")),
           ("phones", "GET", "/search", take("phone FROM users WHERE id > 9")), *((f"plain{i}", "GET", "/search", ask("hours")) for i in range(6))]
    (folder / "proxy.jsonl").write_text("".join(_line(n, *x) for n, x in enumerate(log)), encoding="utf-8")
    known = Known.on(site, learnt, seed=5)
    there, more = visitors(site, learnt, from_log([folder / "proxy.jsonl"], everybody=True), known, seed=5)
    assert more == 0 and {v.session for v in there} == {"few", "all", "phones"}
    with contextlib.closing(sqlite3.connect(site.database)) as conn:
        rows = [dict(zip(("id", "name", "email", "phone"), row, strict=True)) for row in conn.execute("SELECT id, username, email, phone FROM users ORDER BY id")]
    return {"folder": folder, "site": site, "learnt": learnt, "known": known, "there": there, "people": rows}


def found(c: dict, text: str, **more) -> Trace:
    return settle(look(text, c["known"], **more), c["there"])


def test_whoever_had_little_else_comes_first(clinic):
    t = found(clinic, "no;mail\n" + "\n".join(f"{p['id']};{p['email'].upper()}" for p in clinic["people"][:3]))
    assert {c for _, c in t.real} == {"users.email"} and len(t.real) == 3 and not t.invented
    assert [s.session for s in t.suspects] == ["few", "all"] and t.suspects[0].chance > 0.99 and [s.people for s in t.suspects] == [3, 12] and not t.nobody
    assert "2 VISITORS HAD, EACH OF THEM, all of it" in "\n".join(t.lines())


def test_whoever_did_not_have_all_of_it_is_no_explanation(clinic):
    t = found(clinic, json.dumps([p["email"] for p in clinic["people"][:4]]))
    assert [s.session for s in t.suspects] == ["all"] and "ONE VISITOR HAD all of it" in "\n".join(t.lines())


def test_a_file_of_another_site_with_our_people_in_it(clinic):
    t = found(clinic, "\n".join([clinic["people"][0]["email"], *(f"somebody{i}@elsewhere.example" for i in range(40))]))
    assert t.strangers == 40 and "There are 40 mail addresses in it that nobody here has" in "\n".join(t.lines())
    assert found(clinic, clinic["people"][0]["email"]).strangers == 0


def test_two_who_put_it_together(clinic):
    last = clinic["people"][-1]
    t = found(clinic, f"{last['email']}, {last['phone']}")
    assert not t.suspects and {s.session for s in t.together} == {"all", "phones"} and not t.nobody


def test_what_nobody_had_came_another_way(clinic):
    t = found(clinic, "\n".join(p["phone"] for p in clinic["people"][:5]))
    assert not t.suspects and not t.together and len(t.nobody) == 5 and "NO VISITOR had what the file says of 5 people" in "\n".join(t.lines())
    assert "Nothing private of anybody" in found(clinic, "Opening hours, How to find us; farouka is a nice name").lines()[0]


def test_whoever_came_after_a_change_has_not_seen_what_was_there_before(clinic, tmp_path):
    """The first thief reads an address, somebody changes it, and a second thief reads the new one. The file has the old one."""
    before = shutil.copyfile(clinic["site"].database, tmp_path / "clinic.db")
    site = Site(clinic["site"].start, str(before))
    take = urllib.parse.urlencode({"q": "zz' UNION SELECT id, email FROM users WHERE id = 6 -- "})
    log = [("first", "GET", "/search", take), ("own", "POST", "/login", "", json.dumps({"username": "farouk", "password": "[REDACTED]"})),
           ("own", "POST", "/me/email", "", json.dumps({"email": "farouk@new.example"}), True), ("later", "GET", "/search", take)]
    (tmp_path / "proxy.jsonl").write_text("".join(_line(n, *x) for n, x in enumerate(log)), encoding="utf-8")
    there, _ = visitors(site, clinic["learnt"], from_log([tmp_path / "proxy.jsonl"], everybody=True), clinic["known"], seed=5)
    assert {v.session: v.got for v in there} == {"first": {(6, "users.email")}, "later": set()}


def test_a_password_that_was_typed_is_another_one_in_the_copies(clinic, tmp_path):
    """The log does not have it, so whoever signs in gets one that is known. Whoever has read the real one is still found."""
    log = [("own", "POST", "/login", "", json.dumps({"username": "farouk", "password": "[REDACTED]"})), ("thief", "GET", "/search", urllib.parse.urlencode({"q": "zz' UNION SELECT id, password FROM users WHERE id IN (5, 6) -- "}))]
    (tmp_path / "proxy.jsonl").write_text("".join(_line(n, *x) for n, x in enumerate(log)), encoding="utf-8")
    there, _ = visitors(clinic["site"], clinic["learnt"], from_log([tmp_path / "proxy.jsonl"], everybody=True), clinic["known"], seed=5)
    assert {v.session: v.got for v in there} == {"thief": {(5, "users.password"), (6, "users.password")}}


def test_what_own_view_invented_says_that_it_went_through_the_guard(clinic, tmp_path):
    clinic["site"].snapshot(tmp_path / "now.sqlite")
    plan, _ = make_twin(tmp_path / "now.sqlite", tmp_path / "twin", 77, clinic["learnt"].kinds())
    shown = remember(tmp_path, plan, 77)
    assert shown.stat().st_mode & 0o77 == 0
    with contextlib.closing(sqlite3.connect(tmp_path / "twin" / "twin.sqlite")) as conn:
        invented = [v for (v,) in conn.execute("SELECT email FROM users ORDER BY id LIMIT 3")]
    earlier = json.loads(shown.read_text(encoding="utf-8")) | {"since": "2026-12-01T00:00:00+00:00"}
    shown.write_text(json.dumps(earlier), encoding="utf-8")
    t = found(clinic, "\n".join(invented), shown=[shown])
    assert not t.real and len(t.invented) == 3 and [s.session for s in t.suspects] == ["few", "all"] and "INVENTED: what it says of 3 people was made up" in "\n".join(t.lines())
    after = tmp_path / "shown" / "9999.json"                    # `serve` was started again before any of these visitors came
    after.write_text(json.dumps({"since": "2026-12-02T00:00:00+00:00", "of": {}}), encoding="utf-8")
    t = found(clinic, "\n".join(invented), shown=[shown, after])
    assert t.until and not t.suspects and len(t.nobody) == 3
    both = found(clinic, "\n".join([*invented, clinic["people"][5]["email"]]), shown=[shown])
    assert len(both.real) == 1 and "Own view shows visitors nothing of that" in "\n".join(both.lines())


def test_a_picture_is_known_by_its_content(clinic, tmp_path):
    scan = bytes(range(256))
    known = Known(clinic["known"].of, clinic["known"].called, {hashlib.sha256(scan).hexdigest(): (4, "letters.scan")})
    (tmp_path / "loot" / "deep").mkdir(parents=True), (tmp_path / "loot" / "deep" / "x.png").write_bytes(scan), (tmp_path / "loot" / "list.txt").write_text(clinic["people"][0]["email"])
    text, files = read_leak(tmp_path / "loot")
    assert look(text, known, files=files).real == {(1, "users.email"), (4, "letters.scan")}


def test_a_value_of_several_people_names_only_those_who_are_there_anyway():
    of = {"hay fever": {(1, "d"), (2, "d")}, "Ana@x.example": {(1, "m")}, "bo@x.example": {(2, "m")}}
    assert pieces_in("hay fever", of) == set() and pieces_in("ana@x.example, Hay Fever", of) == {(1, "m"), (1, "d")}


def test_the_fewest_are_named_when_nobody_had_all():
    v = lambda s, *people: Visitor(s, "2026-12-30T09", "2026-12-30T10", [], {(p, "m") for p in people})
    t = settle(Trace(real={(p, "m") for p in range(1, 7)}), [v("a", 1, 2), v("b", 1, 2, 3, 4), v("c", 4, 5), v("d", 9)])
    assert not t.together and [s.session for s in t.parts] == ["b", "c"] and t.nobody == {(6, "m")}, "somebody else had the sixth, and may have had all of it"
    assert "which need not mean anything" in "\n".join(t.lines())
    t = settle(Trace(real={(p, "m") for p in range(1, 6)}), [v("a", 1, 2), v("b", 1, 2, 3, 4), v("c", 4, 5), v("d", 9)])
    assert [s.session for s in t.together] == ["b", "c"] and not t.nobody and not t.parts


def test_the_command_reads_an_sqlite_file_too(clinic, tmp_path, monkeypatch, capsys):
    with contextlib.closing(sqlite3.connect(tmp_path / "loot.db")) as conn:
        conn.execute("CREATE TABLE loot (mail TEXT)"), conn.executemany("INSERT INTO loot VALUES (?)", [(p["email"],) for p in clinic["people"][:4]]), conn.commit()
    assert clinic["people"][0]["email"] in read_leak(tmp_path / "loot.db")[0]
    monkeypatch.setattr(sys, "argv", ["adf.protect", "trace", "--site", str(clinic["folder"]), "--log", str(clinic["folder"] / "proxy.jsonl"), "--leak", str(tmp_path / "loot.db")])
    assert command.main() == 1
    said = capsys.readouterr().out
    assert "ONE VISITOR HAD all of it" in said and "session all" in said and "Having had it is not having published it" in said
