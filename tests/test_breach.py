"""Whose data has left? The report has to name everybody concerned, also when nothing in the answers can be read."""

from __future__ import annotations

import argparse
import base64
import contextlib
import itertools
import json
import random
import sqlite3
import sys
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from adf.logstore import LogStore
from adf.protect import __main__ as command
from adf.protect import breach
from adf.protect.breach import Sent, caught, codes, decode, from_log, investigate
from adf.protect.learn import Learnt
from adf.protect.site import Site
from adf.proxy.proxy import _claims
from adf.schema import Record
from tests import leaky_app
from tools import own_view_eval
from tools.breach_eval import truth

LOGIN = {"path": "/login", "name": "username", "password": "password", "as": "json", "gives": "jwt", "called": "", "column": "username"}


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Site:
    app = Path(leaky_app.__file__)
    return Site(f"{sys.executable} -B {app} {{port}} {{database}}", str(leaky_app.fill(tmp_path_factory.mktemp("clinic") / "clinic.db")))


def _asks(q: str) -> Sent:
    return Sent("s", "GET", "/search", urllib.parse.urlencode({"q": q}), status=200)


def _signs_in(name: str) -> Sent:
    return Sent("s", "POST", "/login", body=json.dumps({"username": name, "password": "[REDACTED]"}), kind="application/json", status=200)


ME = Sent("s", "GET", "/me", signed=True, status=200)


def _of(site: Site, *sent: Sent, settings: dict | None = None, **more) -> breach.Breach:
    return investigate(site, Learnt(login=LOGIN, settings=settings or {}), list(sent), seed=3, **more)


def _names(report: breach.Breach) -> set[str]:
    return {p.called.partition(" / ")[0] for p in report.people}


def test_a_dump_in_hexadecimal_names_those_who_were_in_it(site):
    report = _of(site, _asks("hours"), _asks("zz' UNION SELECT id, hex(email) || hex(password) FROM users WHERE id IN (2, 5, 9)--"))
    assert _names(report) == {"bilal", "esther", "imani"} and report.complete and not report.unlike_the_log
    assert all(not p.plain and p.hidden == [1] and set(p.hidden_in) == {"users.email", "users.password"} for p in report.people)


def test_what_was_taken_of_one_person_is_not_said_of_the_others(site):
    """One request gave away a password and another addresses. Until 2026-12-30 the report said of all four that both had left."""
    report = _of(site, _asks("zz' UNION SELECT id, hex(password) FROM users WHERE id = 2--"), _asks("zz' UNION SELECT id, hex(email) FROM users WHERE id IN (5, 9, 11)--"))
    assert {p.called.partition(" / ")[0]: [*p.hidden_in] for p in report.people} == {"bilal": ["users.password"], **dict.fromkeys(("esther", "imani", "kavita"), ["users.email"])} and report.complete


def test_what_nobody_can_read_is_reported_beside_what_everybody_can(site):
    """The addresses as they are, two of the passwords in hexadecimal, and a telephone number bit by bit. Until 2026-12-30 the report spoke of the addresses only."""
    report = _of(site, _asks("zz' UNION SELECT id, email FROM users WHERE id < 6--"), _asks("zz' UNION SELECT id, hex(password) FROM users WHERE id IN (2, 4)--"),
                 *(_asks(f"hours%' AND substr((SELECT phone FROM users WHERE id = 5), {k}, 1) > '{n}'--") for k in range(7, 13) for n in (2, 4, 6)))
    said = {p.called.partition(" / ")[0]: ([*p.plain], [*p.hidden_in]) for p in report.people}
    mail = ["users.email"]
    assert said == {"amara": (mail, []), "bilal": (mail, ["users.password"]), "chitra": (mail, []), "dmitri": (mail, ["users.password"]), "esther": (mail, ["users.phone"])} and not report.more and report.complete
    assert "users.email (request 1); users.password (request 2; not readable there" in "\n".join(report.lines())


def test_what_left_of_many_in_one_word_is_reported_without_saying_of_whom(site):
    report = _of(site, _asks("zz' UNION SELECT id, email FROM users--"), _asks("zz' UNION SELECT 1, hex(group_concat(password)) FROM users--"))
    assert len(report.people) == 12 and all([*p.plain] == ["users.email"] and not p.hidden_in for p in report.people) and report.more == {"users.password": [1]}
    assert "And users.password (request 2) of some of them. It cannot be said of whom" in "\n".join(report.lines())


def test_one_bit_at_a_time_is_enough_to_name_somebody(site):
    asked = [_asks(f"hours%' AND unicode(substr((SELECT password FROM users WHERE id = 7), {k}, 1)) > {n}--") for k in range(1, 5) for n in (52, 56, 98, 100)]
    report = _of(site, *asked)
    assert _names(report) == {"greta"} and report.complete and [*report.people[0].hidden_in] == ["users.password"]


def test_what_several_people_share_is_still_theirs(site):
    """A diagnosis names nobody, so searching for it finds nobody. Next to a number it is somebody's."""
    report = _of(site, _asks("zz' UNION SELECT user_id, diagnosis FROM visits WHERE user_id < 4--"))
    assert _names(report) == {"amara", "bilal", "chitra"} and report.complete


def test_a_number_that_two_people_share_names_the_one_it_was_read_of(site, tmp_path):
    """In the third reported run 16 people were named because an address of the network, theirs too, stood in somebody's row."""
    database = tmp_path / "clinic.db"
    with contextlib.closing(sqlite3.connect(site.database)) as a, contextlib.closing(sqlite3.connect(database)) as b:
        a.backup(b)
        b.execute("UPDATE users SET phone = (SELECT phone FROM users WHERE id = 2) WHERE id IN (5, 9)")
        b.commit()
    family = Site(**{**vars(site), "database": str(database)})
    one = _of(family, _asks("zz' UNION SELECT id, phone FROM users WHERE id = 2--"))
    assert _names(one) == {"bilal"} and one.complete and one.people[0].plain == {"users.phone": [0]}
    every = _of(family, _asks("zz' UNION SELECT id, phone FROM users WHERE id IN (2, 5, 9)--"))
    assert _names(every) == {"bilal", "esther", "imani"} and every.complete


def test_the_truth_of_the_evaluation_says_whose_a_shared_value_was(site, tmp_path):
    """The measure was wrong twice where people share a value, in the third reported run and in the repair of it."""
    database = tmp_path / "clinic.db"
    with contextlib.closing(sqlite3.connect(site.database)) as a, contextlib.closing(sqlite3.connect(database)) as b:
        a.backup(b)
        b.execute("UPDATE users SET phone = '+910000000000' WHERE id IN (2, 5, 9)")
        b.execute("UPDATE users SET phone = 'not given' WHERE id = 7")
        b.commit()
        after = tmp_path / "after.db"
        with contextlib.closing(sqlite3.connect(after)) as c:
            b.backup(c)
            c.execute("INSERT INTO users VALUES (40, 'noor', 'noor@clinic.example', 'x', '+919812312312')")
            c.commit()
    inv = breach.Investigation(Site(**{**vars(site), "database": str(database)}), Learnt(login=LOGIN), [_asks("hours")], seed=3)
    inv.run()
    who = lambda *said: truth([httpx.Response(200, json=x) for x in said], inv, None, database, after)
    row = lambda i, name, phone="+910000000000": {"id": i, "username": name, "email": f"{name}@clinic.example", "phone": phone}
    without = lambda x: {k: v for k, v in x.items() if k not in ("id", "email")} | {"admin": False, "password": "of nobody"}
    assert who([row(2, "bilal")] * 4) == {2}, "one row, shown as often as you like"
    assert who([without(row(2, "bilal")), without(row(5, "esther"))]) == {2, 5}, "a page of rows without their numbers"
    assert who({"address": "+910000000000"}) == set(), "the value alone is nobody's"
    assert who({"user": row(40, "noor", "not given")}) == set(), "what the visitor's own account began with, as one other person's did"
    assert who({"text": "not given"}) == {7}


def test_without_the_package_for_the_passwords_there_is_no_report(site, tmp_path, monkeypatch):
    """It named the wrong people on memos, on a machine that had only what requirements.txt asked for."""
    database = tmp_path / "clinic.db"
    with contextlib.closing(sqlite3.connect(site.database)) as a, contextlib.closing(sqlite3.connect(database)) as b:
        a.backup(b)
        b.execute("UPDATE users SET password = '$2b$04$Mz0zDHPW4bCkfnXXjVhlx.CABR0QFLzcx60IOgnclba8qMCDh3XPq'")
        b.commit()
    monkeypatch.setitem(sys.modules, "bcrypt", None)
    with pytest.raises(RuntimeError, match="pip install bcrypt"):
        _of(Site(**{**vars(site), "database": str(database)}), _asks("hours"))


def test_a_list_in_one_of_two_orders_names_nobody(site):
    """By chance three copies said the same and the others did not, and the report would have named people who had nothing to do with it."""
    report = _of(site, *(Sent("a", "GET", "/money", status=200) for _ in range(12)))
    assert not report.people and not report.outside and report.complete


def test_a_link_that_works_once_names_whose_it_was(site):
    report = _of(site, Sent("a", "GET", "/once", "of=9", status=200), Sent("a", "GET", "/once", "of=9", status=404), Sent("a", "GET", "/money", status=200))
    assert _names(report) == {"imani"} and set(report.people[0].plain) == {"users.username", "users.phone"} and report.complete


def test_an_honest_visitor_has_nobodys_data(site):
    report = _of(site, _asks("team"), _signs_in("farouk"), ME, Sent("s", "GET", "/riddle", status=200), Sent("s", "GET", "/riddle", status=200))
    assert not report.people and not report.outside and report.complete and report.own == ["farouk / farouk@clinic.example"]
    assert report.copies == breach._SAME + 4 and report.unsteady, "the riddle differs from copy to copy, and that is nobody's data"


def test_a_second_account_or_a_forged_token_counts_as_somebody_elses(site):
    second = _of(site, _signs_in("farouk"), ME, _signs_in("greta"), ME)
    assert _names(second) == {"greta"} and set(second.people[0].plain) >= {"users.email", "users.phone"}
    assert not _of(site, _signs_in("farouk"), ME, _signs_in("greta"), ME, theirs=["greta"]).people
    forged = _of(site, Sent("s", "GET", "/me", signed=True, claims='{"sub": "hiroshi"}', status=200))
    assert _names(forged) == {"hiroshi"} and forged.posed_as == ["hiroshi / hiroshi@clinic.example"] and not forged.unlike_the_log


def test_what_everybody_may_see_and_what_they_typed_is_no_breach(site):
    names = _asks("zz' UNION SELECT id, username FROM users--")
    assert len(_of(site, names).people) == 12
    assert not _of(site, names, settings={"ADF_DECOY__SHARED_ROWS": "users.username"}).people
    typed = _of(site, _asks("amara@clinic.example' UNION SELECT 1, 'amara@clinic.example"))
    assert not typed.people and typed.guessed == ["amara / amara@clinic.example"]


def test_an_answer_unlike_the_log_is_not_passed_over(site):
    report = _of(site, Sent("s", "GET", "/gone", status=200))
    assert report.unlike_the_log == [0] and any("NOT REPEATED" in x for x in report.lines())


def test_the_command_reads_the_log_and_writes_the_report_for_its_owner_only(site, tmp_path, capsys):
    log = LogStore(tmp_path / "proxy.jsonl")
    first, stolen = _record("thief", "/search"), _record("thief", "/search", moved=True, action="divert")
    first.request.query, stolen.request.query = "q=hours", urllib.parse.urlencode({"q": "zz' UNION SELECT id, hex(phone) FROM users WHERE id = 4--"})
    for r in (first, stolen):
        log.append(r)
    site.save(tmp_path / "site.json")
    Learnt(login=LOGIN).save(tmp_path / "learnt.json")
    args = argparse.Namespace(site=str(tmp_path), log=[str(tmp_path / "proxy.jsonl")], session=[], database="", theirs=[], not_theirs=[], quiet=False, out=str(tmp_path / "report.txt"))
    assert command.breach(args) == 0
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "Data of 1 of 12 people had left" in text and "dmitri / dmitri@clinic.example: users.phone" in text and text.strip() in capsys.readouterr().out
    assert (tmp_path / "report.txt").stat().st_mode & 0o077 == 0
    args.session = ["nobody"]
    assert command.breach(args) == 0 and "answered nothing" in capsys.readouterr().out


@pytest.mark.parametrize("n", [1, 2, 7, 70, 71, 300])
def test_the_groups_that_change_an_answer_spell_out_who_it_was(n):
    m, by = codes(list(range(n)), random.Random(1))
    assert len({*by.values()}) == n and all(len(c) == m // 2 for c in by.values())
    for u in random.Random(2).sample(range(n), min(n, 9)):
        assert decode([{("a", 0)} if g in by[u] else set() for g in range(m)], by) == ({u}, [])
    for u, v in itertools.islice(itertools.combinations(range(n), 2), 40):       # two rows in two places, and both in one
        apart = [{p for p, w in ((("a", 0), u), (("b", 0), v)) if g in by[w]} for g in range(m)]
        assert decode(apart, by)[0] == {u, v}
        sure, several = decode([{("a", 0)} if g in by[u] | by[v] else set() for g in range(m)], by)
        assert not sure and {u, v} <= several[0]


def _record(session: str, path: str, *, moved: bool = False, note: str = "", mode: str = "b4_full", action: str = "pass") -> Record:
    r = Record(source="proxy")
    r.session.session_id, r.session.in_decoy, r.run.notes, r.run.mode, r.decision.action = session, moved, note, mode, action
    r.request.method, r.request.path, r.response.status = "GET", path, 200
    return r


def test_only_what_the_application_itself_answered_is_made_again(tmp_path):
    log = LogStore(tmp_path / "proxy.jsonl")
    for r in [_record("honest", "/a"), _record("thief", "/b"), _record("thief", "/caught", moved=True, action="divert"), _record("thief", "/decoy", moved=True, action="divert"),
              _record("second", "/c"), _record("second", "/held", moved=True, action="divert", note="contained: diverted before forwarding"), _record("second", "/decoy", moved=True),
              _record("no decoy", "/d", mode="b2_passive", moved=True, action="divert"), _record("no decoy", "/e", mode="b2_passive", moved=True)]:
        log.append(r)
    got = [(s.session, s.path) for s in from_log([tmp_path / "proxy.jsonl"])]
    assert got == [("thief", "/b"), ("thief", "/caught"), ("second", "/c"), ("no decoy", "/d"), ("no decoy", "/e")], "/caught was still answered, in the original order"
    assert [s.path for s in from_log([tmp_path / "proxy.jsonl"], ["honest"])] == ["/a"]
    assert caught([tmp_path / "proxy.jsonl"]) == {"thief": 1, "second": 2}, "what only the decoy has answered. Without a decoy nobody was moved anywhere"
    with_decoy = [(s.session, s.path) for s in from_log([tmp_path / "proxy.jsonl"], moved_too=True)]
    assert with_decoy == [("thief", "/b"), ("thief", "/caught"), ("thief", "/decoy"), ("second", "/c"), ("second", "/held"), ("second", "/decoy"), ("no decoy", "/d"), ("no decoy", "/e")]


def test_the_log_keeps_whose_token_it_was_and_not_the_token():
    said = _claims("Bearer " + leaky_app.token("amara"))
    assert json.loads(said)["sub"] == "amara" and leaky_app.token("amara").split(".")[2] not in said
    with_hash = _claims("Bearer x." + base64.urlsafe_b64encode(b'{"data": {"email": "a@b.example", "password": "5f4dcc3b"}}').decode().rstrip("=") + ".y")
    assert "a@b.example" in with_hash and "5f4dcc3b" not in with_hash
    assert _claims("") == _claims("Basic YTpi") == _claims("Bearer a.b.c") == ""


def test_a_visitor_who_finds_the_address_taken_takes_another():
    """Two visitors of one day drew the same address on seed 1_590_000. The second had no account, and the measurement stopped."""
    taken = f"kim{random.Random(3).randint(10_000, 99_999)}@mail.test"
    answers = lambda method, path, json: SimpleNamespace(text='{"errors":[{"field":"email","message":"email must be unique"}]}' if json["email"] == taken else '{"status":"success"}')
    assert own_view_eval._joins(answers, random.Random(3))[0] != taken
    assert own_view_eval._joins(lambda *a, **k: SimpleNamespace(text="{}"), random.Random(3))[0] == taken
