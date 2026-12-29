"""
A decoy for everybody (adf/proxy/ownview.py): the twin answers every reading request, and only
what a visitor may know is put back. The shop is the one of tests/test_twin.py, plus the
requests that change something.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi import Request
from fastapi.responses import JSONResponse

from adf.decoy import twin
from adf.proxy import Proxy
from adf.proxy.ownview import OwnView, expand
from tests import test_twin as base
from tests.test_twin import MEMBERS, UNION, _login, sha1

ANA, BEN = MEMBERS[1], MEMBERS[2]


def _shop(path: Path):
    app = base._plain_shop(path)
    asked = {"n": len(str(path)) * 7}          # each copy draws its own

    def write(q, *a):
        c = sqlite3.connect(path)
        try:
            n = c.execute(q, a).lastrowid
            c.commit()
            return n
        finally:
            c.close()

    def member(request: Request) -> int:
        import base64
        return json.loads(base64.urlsafe_b64decode(request.headers["authorization"].split(".")[1] + "=="))["id"]

    @app.post("/members")
    async def join(request: Request):
        d = await request.json()
        return {"id": write("INSERT INTO members (email, pwd, role) VALUES (?,?,'buyer')", d["email"], sha1(d["password"]))}

    @app.post("/deliveries")
    async def add(request: Request):
        d = await request.json()
        n = write("INSERT INTO deliveries (member_id, full_name, street, phone) VALUES (?,?,?,?)",
                  member(request), d["full_name"], d["street"], str(d["phone"]))
        return {"id": n, "full_name": d["full_name"]}

    @app.delete("/deliveries/{n}")
    def remove(n: int):
        write("DELETE FROM deliveries WHERE id = ?", n)
        return {"removed": n}

    @app.get("/cards/mine")
    def cards(request: Request):
        rows = sqlite3.connect(path).execute("SELECT phone FROM deliveries WHERE member_id = ?", (member(request),)).fetchall()
        return ["*" * (len(p) - 4) + p[-4:] for (p,) in rows]

    @app.get("/walls/1")
    def wall():
        return [r[0] for r in sqlite3.connect(path).execute("SELECT body FROM delivery_notes WHERE id > 1")]

    @app.post("/walls/1")
    async def post(request: Request):
        d = await request.json()
        return {"id": write("INSERT INTO delivery_notes (delivery, body) VALUES (1, ?)", d["body"])}

    @app.get("/puzzle")
    def puzzle():
        return {"answer": f"n{asked['n']}"}

    @app.post("/puzzle")
    async def solve(request: Request):
        right = (await request.json())["answer"] == f"n{asked['n']}"
        return {"ok": True} if right else JSONResponse({"error": "wrong"}, 401)
    return app


@pytest.fixture
def folder(tmp_path):
    twin.prepare(base._database(tmp_path / "app.sqlite"), tmp_path / "twin", seed=5)
    return tmp_path / "twin"


@pytest.fixture
def shop(folder, tmp_path, monkeypatch):
    monkeypatch.setattr(base, "_plain_shop", base._shop, raising=False)
    monkeypatch.setattr(base, "_shop", _shop)
    proxy = base.build(folder, tmp_path)
    proxy.own_view = OwnView(proxy, "/reviews, /walls/{1-2}", 300, "/puzzle")
    proxy.real = lambda q, *a: sqlite3.connect(folder / "source.sqlite").execute(q, a).fetchall()
    proxy.asked = lambda who: [s[1] for s in proxy.transport.seen if s[0] == who]
    return proxy


def test_nobody_is_caught_and_still_nothing_gets_out(shop):
    shop.meter = shop.policy = None                 # no detector at all
    shop.score_before_forward = False
    c = shop.visitor()
    rows = c.get("/goods", params={"q": UNION}).json()
    assert len(rows) == 3 and not {e for _, e, _, _ in MEMBERS} & {r[1] for r in rows}
    assert "Realname" not in c.get("/deliveries/1").text
    assert "/goods" not in shop.asked("target") and "/deliveries/1" not in shop.asked("target")


def test_a_blind_injection_reads_the_invented_password(shop, folder):
    shop.meter = shop.policy = None
    shop.score_before_forward = False
    c, read = shop.visitor(), ""
    for k in range(1, 9):
        for ch in "0123456789abcdef":
            q = f"Kettle' AND substr((SELECT pwd FROM members WHERE id = 2),{k},1) = '{ch}' -- "
            if c.get("/goods", params={"q": q}).json():
                read += ch
                break
    invented = sqlite3.connect(folder / "twin.sqlite").execute("SELECT pwd FROM members WHERE id = 2").fetchone()[0]
    assert invented.startswith(read) and len(read) == 8 and not sha1(ANA[2]).startswith(read)


def test_an_honest_visitor_sees_their_own_data(shop):
    c = shop.visitor()
    assert _login(c, ANA[1], ANA[2]) == 200
    assert c.get("/me").json() == {"email": ANA[1], "deliveries": [["Ana Realname", "7 Secret Street", "555-010-7788"]]}
    assert "/me" not in shop.asked("target")
    assert c.get("/cards/mine").json() == ["********7788"], "a value shown in part is theirs too"
    assert "Ben" not in c.get("/deliveries/2").text, "and nobody else's"


def test_what_the_site_shows_to_anybody_stays_true_there_and_only_there(shop):
    c = shop.visitor()
    assert c.get("/reviews").json() == [{"by": BEN[1], "text": "Good kettle"}]
    assert BEN[1] not in c.get("/goods", params={"q": UNION}).text


def test_what_somebody_posts_in_public_is_there_for_all_at_once(shop):
    reader = shop.visitor()
    assert reader.get("/walls/1").json() == []
    shop.visitor().post("/walls/1", json={"body": "Best lamp in town"})
    assert reader.get("/walls/1").json() == ["Best lamp in town"]


def test_a_password_is_never_public(shop, folder):
    public: set[str] = set()
    shop.twin.notice_public(public, f"{sha1(ANA[2])} {BEN[1]}")
    assert public == {BEN[1]}


def test_an_injected_login_proves_nothing(shop):
    """The application itself would say yes; this one's login cannot be injected, so the
    proof is asked directly."""
    ok = shop.twin.proven(json.dumps({"email": ANA[1], "password": ANA[2]}))
    assert ok is not None and "Ana Realname" in ok[0] and "Ben Realname" not in ok[0]
    for email, password in ((f"{ANA[1]}' -- ", "x"), (ANA[1], BEN[2]), (ANA[1], sha1(ANA[2])), (BEN[1], ANA[2])):
        assert shop.twin.proven(json.dumps({"email": email, "password": password})) is None


def test_a_wrong_password_never_reaches_the_application(shop):
    c = shop.visitor()
    assert _login(c, ANA[1], "guess") == 401
    assert "/session/new" not in shop.asked("target")


def test_a_newcomer_is_real_to_themselves_and_invented_to_others(shop):
    c = shop.visitor()
    new = {"email": "noor@mail.test", "password": "a-new-password"}
    assert c.post("/members", json=new).status_code == 200
    assert _login(c, new["email"], new["password"]) == 200
    # an escaped letter must not carry the real name past the translation
    c.post("/deliveries", content='{"full_name": "Noor N\\u00e9wcomer", "street": "3 Unseen Road", "phone": 5550107}',
           headers={"content-type": "application/json"})
    mine = c.get("/me").json()
    assert mine == {"email": new["email"], "deliveries": [["Noor Néwcomer", "3 Unseen Road", "5550107"]]}
    assert shop.real("SELECT full_name, street, phone FROM deliveries WHERE id = 3") == [("Noor Néwcomer", "3 Unseen Road", "5550107")]

    thief = shop.visitor()
    loot = thief.get("/goods", params={"q": "zz' UNION SELECT id, email, pwd FROM members UNION SELECT full_name, street, phone FROM deliveries -- "}).text
    for secret in ("noor@mail", "Noor", "Unseen", "5550107", sha1(new["password"])):
        assert secret not in loot, secret


def test_a_newcomer_can_come_back(shop):
    new = {"email": "noor@mail.test", "password": "a-new-password"}
    shop.visitor().post("/members", json=new)
    c = shop.visitor()
    assert _login(c, new["email"], new["password"]) == 200 and c.get("/me").json()["email"] == new["email"]


def test_a_row_is_changed_under_its_real_number(shop, folder):
    """Somebody caught writes in the twin only, so its next row gets a higher number."""
    extra = sqlite3.connect(folder / "twin.sqlite")
    extra.execute("INSERT INTO deliveries (id, member_id, full_name) VALUES (3, 3, 'made by an attacker')")
    extra.commit(), extra.close()
    ben = shop.visitor()
    _login(ben, BEN[1], BEN[2])
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    mine = c.post("/deliveries", json={"full_name": "Ana Realname", "street": "8 Second Street", "phone": "555-010-0001"}).json()["id"]
    assert mine == 4 and shop.real("SELECT max(id) FROM deliveries") == [(3,)]
    c.delete(f"/deliveries/{mine}")
    assert shop.real("SELECT max(id) FROM deliveries") == [(2,)], "the new row is gone, and no other"


def test_a_puzzle_drawn_by_each_copy_can_be_solved(shop):
    c = shop.visitor()
    seen = c.get("/puzzle").json()
    assert c.post("/puzzle", json=seen).status_code == 200
    assert shop.visitor().post("/puzzle", json={"answer": "n0"}).status_code == 401


def test_a_twin_token_does_not_open_the_application(shop):
    c = shop.visitor()
    email = shop.twin.fake_of[ANA[1]]
    assert _login(c, email, twin.honey_password(5, 2)) == 200, "cracked from the dump: good in the twin"
    c.post("/deliveries", json={"full_name": "x", "street": "y", "phone": "z"})
    assert "/deliveries" not in shop.asked("target")


def test_being_diverted_changes_nothing_one_can_see(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    pages = ["/me", "/deliveries/2", "/reviews", "/goods?q=Lamp", "/cards/mine"]
    before = [c.get(p).content for p in pages]
    for state in shop._state.values():
        state.diverted = True
    assert [c.get(p).content for p in pages] == before


def test_pages_are_listed_with_ranges():
    assert expand("/a, /b/{1-3}/c,,") == ["/a", "/b/1/c", "/b/2/c", "/b/3/c"]


def test_it_needs_a_twin(monkeypatch):
    monkeypatch.setenv("ADF_CONTAINMENT__OWN_VIEW", "true")
    monkeypatch.setattr("adf.config._SYSTEM", None)
    with pytest.raises(ValueError, match="own_view"):
        Proxy()


def test_off_by_default(shop):
    assert re.search(r"own_view: false", Path("config/system.yaml").read_text(encoding="utf-8"))
    assert Proxy().own_view is None
