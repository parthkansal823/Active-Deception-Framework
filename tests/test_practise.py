"""Nobody has attacked the clinic, and it has three holes. Does it find them by itself, and does the detector learn from it?"""

from __future__ import annotations

import json
import sys
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import pytest

from adf.protect.breach import Sent
from adf.protect.learn import Learnt
from adf.protect.practise import Practice, Sparring, _with_field
from adf.protect.site import Site
from adf.protect.teach import About, first_moved, learn, names_in, site_dialect, visits
from tests import clinic_versions
from tests.test_retest import JSON, LOGIN, P, _get, _signs_in

SETTINGS = {"ADF_APPLICATION__LOGIN_PATH": "/api/login", "ADF_APPLICATION__USERNAME_FIELD": "username"}


def _honest(who: str, n: int) -> list[Sent]:
    return [_get(who, "/"), _signs_in(who, P[n - 1]["username"]), _get(who, "/api/me", signed=True), _get(who, "/api/search", "Heart"), _get(who, f"/api/patients/{n}", signed=True),
            Sent(who, "POST", "/api/notes", body=json.dumps({"text": "bread"}), kind=JSON, signed=True, status=200), Sent(who, "DELETE", f"/api/notes/{n}", signed=True, status=200)]


def _practised(folder: Path, version: str) -> Practice:
    site = Site(f"{sys.executable} -B {Path(clinic_versions.__file__)} {{port}} {{data}} '{version}'", str(clinic_versions.fill(folder / "clinic.db")))
    return Sparring(site, Learnt(login=LOGIN, settings=SETTINGS), [*_honest("a", 5), *_honest("b", 6)], folder / "practice", seed=17).practise(site_dialect(SETTINGS))


@pytest.fixture(scope="module")
def practised(tmp_path_factory) -> tuple[Path, Practice]:
    folder = tmp_path_factory.mktemp("clinic")
    return folder, _practised(folder, "as it is")


def test_it_finds_the_holes_without_an_attacker(practised):
    _, p = practised
    found = {(s := f.steps[-1]).method + " " + "/".join(urllib.parse.unquote(s.path).split("/")[:3]): f for f in p.found}
    assert found.keys() == {"GET /api/search", "GET /api/patients", "DELETE /api/notes"}, "\n".join(p.lines())
    assert found["DELETE /api/notes"].does == "changes" and found["GET /api/patients"].does == "reads"
    assert any(f.how == "a command that shows another table" for f in p.found) and any("GET /api/patients/*" in x for x in p.lines())


def test_nobody_real_is_in_what_it_keeps(practised):
    _, p = practised
    said = "\n".join(f"{r.request.path} {r.request.query} {r.request.body}" for v in p.visits for r in v.records)
    assert len(said) > 500 and not any(x[k] in said for x in P for k in ("username", "email", "phone", "full_name"))


def test_the_detector_learns_from_it(practised):
    """On the next day somebody walks through the records of others, somebody deletes their notes, and everybody else does what they always do."""
    folder, p = practised
    walk = [_signs_in("walk", P[2]["username"]), *(_get("walk", f"/api/patients/{n}", signed=True) for n in range(4, 24))]
    deletes = [_signs_in("del", P[2]["username"]), *(Sent("del", "DELETE", f"/api/notes/{n}", signed=True, status=200) for n in range(1, 9))]
    from adf.protect.practise import _record
    honest = {"a": _honest("a", 5), "b": _honest("b", 6)}
    day = lambda sent, name: [_record(s, name, k, f"2026-01-02T00:{k // 60:02}:{k % 60:02}+00:00") for k, s in enumerate(sent)]
    seen = lambda which, harmful=(): visits([r for name, sent in which.items() for r in day(sent, name)], {name: set() for name in which}, site_dialect(SETTINGS))
    known = About(names_in(folder / "clinic.db") | p.names, {"api", "search", "patients", "notes", "me", "login"}, 2)
    taught, w = learn([*seen(honest), *p.visits], known)
    at = {v.session: (first_moved(v, None, None), first_moved(v, taught, w)) for v in seen(honest | {"walk": walk, "del": deletes, "c": _honest("c", 9)})}
    assert at["walk"][0] is None and 0 < at["walk"][1] < 8 and at["del"][0] is None and 0 < at["del"][1] < 8, at
    assert at["a"] == at["b"] == at["c"] == (None, None)


def test_a_repaired_site_gives_it_nothing(tmp_path):
    p = _practised(tmp_path, "right")
    assert not p.found and not p.visits and p.tried > 100


def test_a_field_is_written_into_a_request():
    s = Sent("", "POST", "/api/users", body='{"name": "x"}', kind=JSON)
    assert json.loads(_with_field(s, "admin", True).body) == {"name": "x", "admin": True}
    assert _with_field(Sent("", "POST", "/a", body="[1]"), "admin", True).body == "[1]"


def test_a_command_that_shows_a_table_puts_words_into_some_columns_only():
    """Juice Shop reads the seventh column of a product as a list, so a password in each of ten was an error, and the hole stayed unknown (2026-12-31)."""
    s = Sparring.__new__(Sparring)
    users = SimpleNamespace(name="users", key="id", columns={"id": "INTEGER", "password": "TEXT", "email": "TEXT"}, kinds={"password": "password", "email": "email"})
    s.plan = SimpleNamespace(identity="users", tables={"users": users})
    ask = lambda q: [Sent("a", "GET", "/search", urllib.parse.urlencode({"q": q}), status=200)]
    s.answered = [("a command in q", ask("' OR 1=1-- "), 500), ("a command in q", ask("')) OR 1=1-- "), 200)]
    tried = [urllib.parse.parse_qs(steps[-1].query)["q"][0] for _, steps in s._unions()]
    assert """zq')) UNION SELECT 1, "password", 3, "password" FROM "users"-- """ in tried and """zq')) UNION SELECT "password", 2, "password", 4 FROM "users"-- """ in tried
    assert """zq')) UNION SELECT "email", "email", "email" FROM "users"-- """ in tried and len(tried) == len(set(tried))


def test_a_limit_cuts_off_the_last_of_many_and_no_page():
    from adf.protect.practise import _in_turn
    assert list(_in_turn([range(10, 15), "a", [], (1, 2)])) == [10, "a", 1, 11, 2, 12, 13, 14]


def test_somebody_else_s_row_is_tried_with_me_as_its_owner():
    from types import SimpleNamespace as N
    plan = N(identity="Users", tables={"Users": N(refs={}), "Addresses": N(refs={"user_id": "Users", "city_id": "Cities"}), "Cities": N(refs={})})
    me = N(plan=plan, _mine={7}, _households=lambda: {})
    assert Sparring._owner_in(me, Sent("", "GET", "/api/Addresses/3"), "Addresses") == [("user_id", 7), ("userId", 7)]
    assert Sparring._owner_in(me, Sent("", "GET", "/api/cities/3"), "cities") == [] == Sparring._owner_in(N(plan=plan, _mine=set()), Sent("", "GET", "/api/Addresses/3"), "Addresses")
    ours = N(plan=plan, _mine={7}, _households=lambda: {"Cities": ([5], [6])})
    assert Sparring._owner_in(ours, Sent("", "GET", "/api/Addresses/3"), "Addresses") == [("user_id", 7), ("userId", 7), ("city_id", 5), ("cityId", 5)], "and the household I am in"


def test_what_was_made_of_a_visitor_who_is_left_out_is_left_out_too():
    from adf.protect.practise import _record
    from tools.practise_eval import without
    visit = lambda *sent: visits([_record(s, "v", k, f"2026-01-01T00:00:{k:02}+00:00") for k, s in enumerate(sent)], {"v": set()}, site_dialect(SETTINGS))[0]
    shops, complains = visit(_get("", "/api/items/4")), visit(_get("", "/api/items/5"), Sent("", "POST", "/api/complaints", status=200))
    own = [visit(_get("", "/api/items/9")), visit(Sent("", "POST", "/api/Complaints", status=200)), visit(_get("", "/api/complaints"))]
    assert without(own, [complains], [shops], set(), {}) == own[:1]
    assert without(own, [complains], [shops], set(), {"/api/complaints": {}}) == [own[0], own[2]], "a page that `learn` has found is attacked without anybody"
