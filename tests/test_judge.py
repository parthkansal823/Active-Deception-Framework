"""The judge names whoever got private data of others, from the log alone, and nobody else."""

from __future__ import annotations

import contextlib
import json
import random
import shutil
import sqlite3
import sys
import urllib.parse
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import httpx
import pytest

from adf.decoy.credential import honey_password
from adf.protect import learn
from adf.protect.breach import Sent, _written, codes
from adf.protect.judge import MANY, Declared, Judge, Verdict, _as_answered, _same_but_for_the_clock
from adf.protect.learn import Learnt
from adf.protect.site import Copy, Site, Store
from tests import leaky_app

LOGIN = {"path": "/login", "name": "username", "password": "password", "as": "json", "gives": "jwt", "called": "", "column": "username"}


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Site:
    app = Path(leaky_app.__file__)
    return Site(f"{sys.executable} -B {app} {{port}} {{database}}", str(leaky_app.fill(tmp_path_factory.mktemp("clinic") / "clinic.db")))


def _asks(who: str, q: str) -> Sent:
    return Sent(who, "GET", "/search", urllib.parse.urlencode({"q": q}), status=200)


def _signs_in(who: str, name: str) -> Sent:
    return Sent(who, "POST", "/login", body=json.dumps({"username": name, "password": "[REDACTED]"}), kind="application/json", status=200)


def _adds(who: str, title: str) -> Sent:
    return Sent(who, "POST", "/pages", body=json.dumps({"title": title}), kind="application/json", status=200)


def _me(who: str) -> Sent:
    return Sent(who, "GET", "/me", signed=True, status=200)


def _judged(site: Site, *sent: Sent, **settings) -> dict[str, Verdict]:
    return {v.session: v for v in Judge(site, Learnt(login=LOGIN), list(sent), seed=5, settings=settings).judge()}


def test_everybody_in_one_log_is_judged_by_what_they_obtained(site):
    """An open dump, one in hexadecimal and one yes or no at a time. Between them people who look at their own page, and look like nothing or like an attack."""
    out = _judged(site, _signs_in("own", "farouk"), _asks("dump", "zz' UNION SELECT id, email FROM users--"), _me("own"),
                  _asks("hex", "hours"), _asks("hex", "zz' UNION SELECT id, hex(password) FROM users WHERE id = 6--"),
                  *(_asks("blind", f"hours%' AND unicode(substr((SELECT password FROM users WHERE id = 7), {k}, 1)) > {n}--") for k in range(1, 4) for n in (52, 56, 98)),
                  _signs_in("other", "greta"), _me("other"), _asks("words", "please select one from the list"), _asks("noise", "hours' OR 1=1--"),
                  Sent("riddle", "GET", "/riddle", status=200))
    assert {s for s, v in out.items() if v.hostile} == {"dump", "hex", "blind"}
    assert out["hex"].of_others == [1] and out["own"].accounts == ["farouk / farouk@clinic.example"]


def test_a_list_in_one_of_two_orders_makes_nobody_an_attacker(site):
    """Homebox sorts its currencies by name, and two have the same one. In one case of four three copies with the same data agreed by chance and the others did not: five of twenty guests who opened
    that page were called hostile, and practice took it for a hole that a lock has to close (2026-12-31)."""
    out = _judged(site, *(Sent(f"guest{n}", "GET", "/money", status=200) for n in range(24)), _asks("dump", "zz' UNION SELECT id, email FROM users ORDER BY 2--"),
                  _asks("order", "' ORDER BY (SELECT password FROM users WHERE users.id = pages.id)--"))
    assert {s for s, v in out.items() if v.hostile} == {"dump", "order"}, "an order that depends on somebody's password still counts"


def test_a_link_that_works_once_is_still_held_against_whoever_opened_it(site):
    """Asked again, every copy says that there is nothing. That is no chance: it was the answer to the first who came."""
    out = _judged(site, Sent("thief", "GET", "/once", "of=9", status=200), Sent("late", "GET", "/once", "of=9", status=404), _asks("next", "hours"))
    assert {s for s, v in out.items() if v.hostile} == {"thief"}


def test_asked_again_a_visitor_goes_on_as_if_nothing_had_been(site):
    out = _judged(site, _signs_in("own", "farouk"), _asks("own", "zz' UNION SELECT id, email FROM users--"), _me("own"), _asks("own", "hours"))
    assert out["own"].of_others == [1] and not out["own"].unlike


def test_an_application_that_writes_after_it_has_answered_makes_nobody_an_attacker(site):
    """Juice Shop does. On a busy machine one copy had not written yet when all of them were compared, and an honest visitor was called hostile."""
    later = lambda n: Sent("honest", "POST", "/pages/later", body=json.dumps({"title": f"hours of day {n}"}), kind="application/json", status=200)
    out = _judged(site, *(x for n in range(4) for x in (later(n), _asks("next", "hours"))), _adds("thief", "x' || (SELECT password FROM users WHERE id = 9) || '"), _asks("last", "hours"))
    assert {s for s, v in out.items() if v.hostile} == {"thief"}, "and whoever copies a secret into a page is still found"


def test_whoever_reads_the_password_of_somebody_who_signs_in_the_same_day(site, tmp_path):
    """The site keeps passwords as they are. In both copies greta had an invented one instead, of a word and a number, and where the two words were the same, all answers were the same (2026-12-30)."""
    real = 'Tam"b&7%'
    with contextlib.closing(sqlite3.connect(shutil.copyfile(site.database, tmp_path / "plain.db"))) as conn:
        conn.execute("UPDATE users SET password = username || '-Word!' || id"), conn.execute("UPDATE users SET password = ? WHERE id = 7", (real,)), conn.commit()
    asked = []
    for k, c in enumerate(real[:4], 1):                 # one yes or no at a time, as the real one was found
        lo, hi = 32, 126
        while lo < hi:
            mid = (lo + hi) // 2
            asked.append(_asks("blind", f"hours%' AND unicode(substr((SELECT password FROM users WHERE id = 7), {k}, 1)) > {mid}--"))
            lo, hi = (mid + 1, hi) if ord(c) > mid else (lo, mid)
    seed = next(s for s in range(1, 1000) if honey_password(s, 7)[:6] == honey_password(s + 7919, 7)[:6])
    plain = replace(site, database=str(tmp_path / "plain.db"))
    judge = Judge(plain, Learnt(login=LOGIN), [*asked, _signs_in("greta", "greta"), _me("greta")], seed=seed, settings={})
    out = {v.session: v for v in judge.judge()}
    assert out["blind"].hostile and not out["greta"].hostile and out["greta"].unlike == 0 and not judge.stand_ins
    assert "greta" in judge.pages[-1].text, "the real one, with a quote and an ampersand, opened the account"


def test_a_password_is_written_as_the_body_needs_it():
    assert json.loads('{"p": "' + _written('a"b\\é', "[REDACTED]", "application/json") + '"}') == {"p": 'a"b\\é'}
    assert _written("a&b c", "%5BREDACTED%5D", "") == _written("a&b c", "[REDACTED]", "application/x-www-form-urlencoded") == "a%26b%20c"


def test_a_second_account_and_a_forged_token_are_not_their_own(site):
    out = _judged(site, _signs_in("one", "farouk"), _me("one"), _signs_in("two", "farouk"), _me("two"), _signs_in("two", "greta"), _me("two"),
                  Sent("forged", "GET", "/me", signed=True, claims='{"sub": "farouk"}', status=200))
    assert not out["one"].hostile and out["two"].of_others == [2, 3] and out["forged"].hostile, "farouk signing in elsewhere does not make the forged one farouk's"


def test_a_login_that_failed_opens_nobodys_data(site):
    """Some applications refuse with status 200. Typing a victim's name and any password would have made everything of theirs the attacker's own."""
    refused = replace(_signs_in("s", "greta"), refused=True)
    out = _judged(site, refused, _asks("s", "zz' UNION SELECT id, email FROM users WHERE id = 7--"), _signs_in("honest", "greta"), _me("honest"))
    assert out["s"].hostile and not out["s"].accounts and not out["honest"].hostile
    assert not _judged(site, _signs_in("s", "greta"), _asks("s", "zz' UNION SELECT id, email FROM users WHERE id = 7--"))["s"].hostile, "with the right password it is their own"


def test_what_an_attack_leaves_behind_is_held_against_nobody_else(site):
    """The row is there or not, depending on a password. Everybody after it gets another number, or did in the first version: 11 of 25 honest sessions on a shop."""
    sneaks = "a'), ((SELECT substr(password, 1, 3) FROM users WHERE id = 4)) --"
    sometimes = "b') RETURNING CASE WHEN (SELECT unicode(password) % 2 FROM users WHERE id = 9) THEN 1 ELSE abs(-9223372036854775808) END --"
    out = _judged(site, _adds("early", "Before"), _adds("sneaks", sneaks), _adds("sometimes", sometimes), _adds("late", "After"), _asks("late", ""), _asks("reads", ""))
    assert out["sneaks"].of_others == [0], "its answer says nothing, what it wrote does"
    assert not any(out[s].hostile for s in ("early", "late", "reads"))


@pytest.mark.parametrize("a, b, same", [
    (1798607900, 1798607901, True), (1798607900123, 1798607901004, True), (1798607900.2, 1798607901.1, True), (1798607900, 1798694300, False), (12, 13, False), (12, 12, True), (None, 5, False),
    ("2026-12-30 10:46:05.999 +00:00", "2026-12-30 10:46:06.001 +00:00", True), ("2026-12-30T10:46:05Z", "2026-12-30T10:46:06Z", True), ("2026-12-30 10:00:00", "2026-11-02 15:30:00", False),
    ('{"at": "2026-12-30T10:46:05Z", "of": "greta"}', '{"at": "2026-12-30T10:46:06Z", "of": "greta"}', True),
    ('{"at": "2026-12-30T10:46:05Z", "of": "greta"}', '{"at": "2026-12-30T10:46:06Z", "of": "amara"}', False), ("a", "b", False), ("a", "a", True)])
def test_a_second_that_passes_says_nothing_about_anybody(a, b, same):
    assert _same_but_for_the_clock(a, b) is same


def test_somebody_who_writes_when_the_second_changes_is_not_an_attacker(site, monkeypatch):
    """One honest session in 32 on memos: one of eleven copies had written its row a second later, and the three that are alike had not."""
    rows, seen = Store.rows, []

    def later(self, tables):
        if self not in seen:
            seen.append(self)
        out = rows(self, tables)
        if seen.index(self) == 5:                       # one of the copies in which people have other data
            out["pages"] = {r: (*row[:-1], row[-1] + 1 if row[-1] else 0) for r, row in out["pages"].items()}
        return out
    monkeypatch.setattr(Store, "rows", later)
    out = _judged(site, _adds("honest", "Before"), _asks("honest", "hours"))["honest"]
    assert len(seen) > 5 and not out.hostile


def test_pages_declared_to_show_something_and_how_much_of_it_is_too_much(site):
    d = Declared("/feedback, =/status, =/member/{id}, /people/{name}, /list/{1-3}, /photos:caption", closed="/people/_all")
    get = lambda path, **k: Sent("s", "GET", path, **k)
    assert all(d.shows(get(p)) for p in ("/feedback", "/list/2", "/photos")) and not d.shows(get("/feedback", query="q=x")) and not d.shows(get("/status"))
    assert all(d.shows_among_others(get(p)) for p in ("/status", "/member/7", "/people/amara")) and not d.shows_among_others(replace(get("/member/7"), method="PUT"))
    assert not any(d.shows_among_others(get(p)) for p in ("/people/_all", "/people/x' OR 1", "/member/7/keys"))
    assert _judged(site, _me("x"), Sent("s", "GET", "/me", signed=True, claims='{"sub": "greta"}', status=200), ADF_DECOY__PUBLIC_PAGES="=/me")["s"].looked_up == [0]
    many = [Sent("s", "GET", "/me", signed=True, claims=json.dumps({"sub": n}), status=200) for n in leaky_app.PEOPLE[:MANY + 3]]
    out = _judged(site, *many, ADF_DECOY__PUBLIC_PAGES="=/me")["s"]
    assert out.hostile and out.people_looked_up > MANY and out.of_others[0] >= MANY


def test_nobody_may_look_others_up_where_the_owner_has_said_no():
    """`learn` lists a page as one that may show something of others. The owner said no, and still five records of other patients were nobody's concern (2026-12-30)."""
    said = {"ADF_DECOY__PUBLIC_PAGES": "/, =/api/patients/{id}, =/api/doctors, /people/{name}", "ADF_DECOY__SHARED_ROWS": "", "ADF_DECOY__MEMBER_ROWS": ""}
    pages = lambda **more: _as_answered(said | {f"ADF_DECOY__{k}": v for k, v in more.items()})["ADF_DECOY__PUBLIC_PAGES"]
    assert pages() == "/, /people/{name}"
    assert pages(SHARED_ROWS="patients.username:members@/api/patients/{id}") == "/, =/api/patients/{id}, /people/{name}", "yes to this page, and to no other"
    assert pages(SHARED_ROWS="post[audience=PUBLIC]") == pages(MEMBER_ROWS="room_person.account_id>room_id") == said["ADF_DECOY__PUBLIC_PAGES"], "open wherever it stands"


def test_for_every_two_people_one_copy_tells_them_apart():
    """What the judge rests on: some copy has the other one changed and them not."""
    m, by = codes([f"p{i}" for i in range(70)], random.Random(1))
    assert m == 8 and all(by[b] - by[a] for a in by for b in by if a != b)


@pytest.mark.parametrize("answer, typed, something", [
    ({"data": []}, "/notes/99", False), ({"note": "The Tea"}, "/notes/7", True), ({"error": "nobody is called asha"}, "/users/asha/orders", False), ({"searched": "asha", "found": 0}, "/search\nq=asha", False),
    ({"user": "asha", "wrote": "The Tea"}, "/users/asha", True), ({"total": 12}, "/orders/7", False), ({"total": 48213}, "/orders/7", True)])
def test_an_answer_that_only_says_what_was_asked_says_nothing(answer, typed, something):
    import httpx

    from adf.protect.breach import _pieces
    from adf.protect.judge import shows
    assert shows(_pieces(httpx.Response(200, json=answer)), {"asha", "The Tea", "48213"}, typed) is something
    assert not shows(_pieces(httpx.Response(404, json=answer)), {"asha", "The Tea", "48213"}, typed)


def test_it_says_which_requests_were_in_vain(site):
    """Refused, or answered with nothing of what is stored. Who only made such requests is no example of what honest visitors do (adf/protect/teach.py)."""
    out = _judged(site, _signs_in("asks", "farouk"), _me("asks"), _asks("asks", "hours"), _asks("asks", "nothing is called so"), Sent("asks", "GET", "/nowhere", status=404),
                  Sent("asks", "GET", "/me", status=401), _asks("asks", "zz' UNION SELECT 1, 'made up by me'--"), Sent("asks", "GET", "/", status=200),
                  _adds("asks", "written by me"))
    assert out["asks"].in_vain == [3, 4, 5, 6, 7] and not out["asks"].hostile


def test_what_needs_no_second_look():
    """Names made up for one copy cannot be there by chance, nor what is told beside them. A list in another order can, and so can a page that is gone."""
    from adf.protect.breach import _otherwise, _pieces, _shows
    says = lambda x, status=200: httpx.Response(status, json=x)
    first = says({"people": [{"name": "amara", "size": 41}, {"name": "bilal", "size": 7}], "order": ["XCG", "ANG"], "total": 2})
    sure = lambda x, status=200: _shows(r := says(x, status), _otherwise(_pieces(first), r, set(), set()), set(), {"quillon"})
    assert sure({"people": [{"name": "quillon", "size": 52}, {"name": "bilal", "size": 7}], "order": ["XCG", "ANG"], "total": 2})
    assert not sure({"people": [{"name": "quillon", "size": 52}, {"name": "bilal", "size": 7}], "order": ["ANG", "XCG"], "total": 2}), "the order may still be chance"
    assert not sure({"people": [{"name": "quillon", "size": 41}, {"name": "bilal", "size": 8}], "order": ["XCG", "ANG"], "total": 2}), "the size of another entry"
    assert not sure({}, 404)


@pytest.mark.parametrize("form, hostile", [("%m/%d/%Y, %I:%M:%S %p", False), ("%d-%b-%Y %H:%M:%S", False), ("%d.%m.%Y %H:%M:%S", False), ("%Y/%m/%d %H:%M:%S", False), ("3/4/2019 %H:%M:%S", True)])
def test_a_list_of_files_says_when_a_copy_was_started_and_nothing_about_anybody(site, monkeypatch, form, hostile):
    """A person recorded by others looked into /ftp of the shop. On a busy computer the copies with other data had been started a second after those that are alike, and in two of three tries the judge called that person hostile."""
    ready, people = Copy._ready, lambda at: sqlite3.connect(at).execute("SELECT * FROM users JOIN visits ON user_id = users.id").fetchall()

    def started(self, *how):
        ready(self, *how)
        (Path(self.database).parent / "written").write_text(datetime.now().strftime(form.replace("%S", "30" if people(self.database) == people(site.database) else "32")))
    monkeypatch.setattr(Copy, "_ready", started)
    assert _judged(site, Sent("s", "GET", "/files", status=200))["s"].hostile is hostile, "a day long ago may be somebody's"


@pytest.mark.parametrize("text, left", [
    ("legal.md 1/1/2027 5:28:12 AM 3 kB", "legal.md T 3 kB"), ("a 01/01/2027, 17:28:12 b", "a T b"), ("a 01-Jan-2027 05:28 b", "a T b"), ("2027-01-01 05:28", "T"), ("2.1.2027 05:28", "T"),
    ("born 1/1/1987 5:28:12 AM", "born 1/1/1987 5:28:12 AM"), ("12/12/2026 10:00", "12/12/2026 10:00"), ("99/99/2027 10:00", "99/99/2027 10:00"), ("10.0.20.2027 10:00", "10.0.20.2027 10:00"), ("1/1/2027 and 5 more", "1/1/2027 and 5 more")])
def test_only_the_moments_of_today_are_left_out(monkeypatch, text, left):
    monkeypatch.setattr(learn.time, "time", lambda: datetime(2027, 1, 1, 9, 30).timestamp())
    assert learn._just_now(text) == left
