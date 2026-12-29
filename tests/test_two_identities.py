"""
Two identities: one types a guess, another reads what became of it. Whatever anybody sees must be the same for a right guess
as for a wrong one, or an attacker can try a list. Found on 2026-12-29: a stranger's real value was replaced on
its way to the twin and any other text was not. The one who typed it could not see that, somebody else could.
"""

from __future__ import annotations

import json
import sqlite3

import pytest
from fastapi import Request

from tests import test_own_view as own
from tests import test_twin as base
from tests.test_own_view import folder, shop  # noqa: F401  (fixtures)
from tests.test_own_view_by_name import _enter, club  # noqa: F401
from tests.test_twin import MEMBERS, _login

ANA, BEN = MEMBERS[1], MEMBERS[2]
#: A real private value of Ben's, and one of the same form that is nobody's.
PAIRS = [(BEN[1], "bob.real@shop.test"), ("9 Hidden Road", "8 Bidden Toad"), ("555-010-9911", "555-020-8822"), ("Ben Realname", "Bob Realmane")]


@pytest.fixture(autouse=True)
def _with_a_public_shelf(monkeypatch):
    """Somewhere to write that the schema does not call private."""
    before = own._shop

    def shop_(path):
        app = before(path)

        @app.put("/goods/{n}")
        async def rename(n: int, request: Request):
            d = await request.json()
            c = sqlite3.connect(path)
            c.execute("INSERT OR REPLACE INTO goods VALUES (?, ?, 1.0)", (n, d.get("title") or d.get("email")))
            c.commit(), c.close()
            return {"renamed": n}
        return app
    monkeypatch.setattr(own, "_shop", shop_)


def _all(c, columns: str, table: str) -> list:
    return c.get("/goods", params={"q": f"zz' UNION SELECT {columns} FROM {table} -- "}).json()


@pytest.mark.parametrize("right, wrong", PAIRS)
@pytest.mark.parametrize("made", ["'{}'", "upper('{}')", "hex('{}')", "substr('{}', 1, 5)", "'{0}' || '{0}'"])
def test_an_answer_does_not_tell_a_right_guess(shop, right, wrong, made):
    """The database can put any text together. What comes out must not depend on whether it is somebody's."""
    c, plain = shop.visitor(), sqlite3.connect(":memory:")
    for g in (right, wrong):
        want = plain.execute(f"SELECT {made.format(g)}").fetchone()[0]
        assert _all(c, f"1, {made.format(g)}, 3", "goods") == [[1, want, 3]]
    pieces = [_all(c, f"1, '{g[:4]}' || '{g[4:]}', 3", "goods")[0][1] == g for g in (right, wrong)]
    assert pieces == [True, True]


@pytest.mark.parametrize("right, wrong", PAIRS)
def test_somebody_else_sees_a_right_guess_as_they_see_a_wrong_one(shop, right, wrong):
    a, b = shop.visitor(), shop.visitor()
    _login(a, ANA[1], ANA[2])
    a.put("/goods/11", json={"title": right}), a.put("/goods/12", json={"title": wrong})
    rows = dict((r[0], r[1]) for r in b.get("/goods").json())
    assert rows[11] == right and rows[12] == wrong
    assert _all(b, "id, substr(title, 1, 6), 3", "goods WHERE id > 10") == [[11, right[:6], 3], [12, wrong[:6], 3]]
    for g, n in ((right, 11), (wrong, 12)):
        assert _all(b, "id, 2, 3", f"goods WHERE title = '{g}'") == [[n, 2, 3]], "and it can be looked for"


def test_a_guess_searched_for_first_is_no_different_in_a_private_field(shop):
    a, b = shop.visitor(), shop.visitor()
    _login(a, ANA[1], ANA[2])
    tried = [MEMBERS[0][1], BEN[1], *(f"guess{i}@shop.test" for i in range(4))]        # the first two are somebody's
    for g in tried:
        a.get("/goods", params={"q": g})
        assert a.post("/deliveries", json={"full_name": "Ana Realname", "street": g, "phone": "555-010-7788"}).status_code == 200
    theirs = [r[1] for r in _all(b, "id, street, 3", "deliveries WHERE id > 2")]
    assert len(theirs) == 6 and not any("@" in t for t in theirs), "streets, all of them"
    assert [r[1] for r in _all(a, "id, street, 3", "deliveries WHERE id > 2")] == tried, "the writer's own"


def _remarks(shop, tmp_path) -> list[str]:
    lines = [json.loads(x) for f in tmp_path.glob("*.jsonl") for x in f.read_text(encoding="utf-8").splitlines()]
    return [r["run"]["notes"] for r in lines if "real value" in (r["run"]["notes"] or "")]


def test_the_log_says_where_the_twin_holds_a_real_value(shop, tmp_path):
    """`/reviews` of this shop is not in its database. Declared public in one field only, its other field is a leak
    until the page is declared as one with data from elsewhere, and the operator must hear of it."""
    from adf.proxy.ownview import OwnView
    for declared, leaks in (({"public_pages": "/reviews:text"}, True), ({"public_pages": "/reviews:text", "outside_pages": "/reviews"}, False)):
        shop.own_view = OwnView(shop, declared.get)
        c = shop.visitor()
        assert (BEN[1] in c.get("/reviews").text) == leaks
        c.get("/echo", params={"say": BEN[1]})          # a guess that comes back at once is no news
        assert len(_remarks(shop, tmp_path)) == 1 and "outside_pages" in _remarks(shop, tmp_path)[0], "from the first round"


def test_a_value_allowed_once_is_not_given_away_where_it_is_accepted(shop):
    """The field is called like a column that holds each value once. Here the application takes it all the same."""
    shop.twin._once = {"email"}
    a, b = shop.visitor(), shop.visitor()
    _login(a, ANA[1], ANA[2])
    a.put("/goods/11", json={"email": BEN[1]}), a.put("/goods/12", json={"email": PAIRS[0][1]})
    bens = _all(b, "id, email, 3", "members WHERE id = 3")[0][1]
    shown = [r[1] for r in _all(b, "id, title, 3", "goods WHERE id > 10")]
    assert "@" in bens and bens not in shown and BEN[1] not in shown and PAIRS[0][1] not in shown and all("@" in s for s in shown)
    assert [r[1] for r in _all(a, "id, title, 3", "goods WHERE id > 10")] == list(PAIRS[0])


def test_a_word_in_an_address_does_not_tell_whether_somebody_is_called_so(club):  # noqa: F811
    """`tomas` is a username, `lomas` is nobody's. Meera keeps a note under each and looks for it by address."""
    c = club.visitor()
    _enter(c, "meera7", "Plum-4821")
    seen = []
    for g in ("tomas", "lomas"):
        assert c.post("/notes", json={"title": g, "secret_text": "x"}).status_code == 200
        club.transport.told.clear()
        c.get(f"/shelf/{g}/open")
        seen.append(any(f"/shelf/{g}/" in t for t in club.transport.told))
    assert seen[0] == seen[1]


def _moved(shop, c) -> None:
    c.get("/goods")
    for state in shop._state.values():
        if state.own.key not in shop.known_before:
            state.diverted = True


def test_what_somebody_moved_by_mistake_types_is_no_strangers_to_read(shop):
    """Their new address went into the decoy as it was, and everybody else in the decoy could read it (2026-12-29)."""
    shop.known_before = set()
    ana = shop.visitor()
    _login(ana, ANA[1], ANA[2])
    _moved(shop, ana)
    new = {"full_name": "Ana Newname", "street": "1 Unseen Road", "phone": "555-777-1234"}
    assert ana.post("/deliveries", json=new).json()["full_name"] == new["full_name"]
    assert new["street"] in ana.get("/me").text, "their own they see"
    assert not shop.real("SELECT 1 FROM deliveries WHERE street = '1 Unseen Road'"), "a caught visitor changes nothing real"
    thief = shop.visitor()
    _moved(shop, thief)
    loot = str(_all(thief, "id, full_name || street || phone, 3", "deliveries"))
    assert len(loot) > 60 and not any(v in loot for v in new.values())


def test_somebody_who_joined_in_the_decoy_can_come_back(shop):
    shop.known_before = set()
    c = shop.visitor()
    _moved(shop, c)
    assert c.post("/members", json={"email": "new.face@mail.test", "password": "Plum-Tree-9"}).status_code == 200
    assert _login(c, "new.face@mail.test", "Plum-Tree-9") == 200 and c.get("/me").json()["email"] == "new.face@mail.test"
    again = shop.visitor()
    assert _login(again, "new.face@mail.test", "wrong") == 401
    assert _login(again, "new.face@mail.test", "Plum-Tree-9") == 200 and again.get("/me").json()["email"] == "new.face@mail.test"
    assert "new.face" not in str(_all(shop.visitor(), "id, email, 3", "members"))
    thief = shop.visitor()
    _moved(shop, thief)
    assert "new.face" not in str(_all(thief, "id, email, 3", "members"))


def test_a_password_changed_in_the_decoy_works_there_and_changes_nothing_real(shop):
    """An honest visitor moved by mistake must be able to go on: the new password opens the account, for them and later."""
    shop.known_before = set()
    ana = shop.visitor()
    _login(ana, ANA[1], ANA[2])
    _moved(shop, ana)
    before = shop.real("SELECT pwd FROM members")
    assert ana.get("/password", params={"current": ANA[2], "new": "Quiet-Pond-41", "repeat": "Quiet-Pond-41"}).status_code == 200
    assert shop.real("SELECT pwd FROM members") == before
    later = shop.visitor()
    assert _login(later, ANA[1], "Quiet-Pond-41") == 200 and later.get("/me").json()["email"] == ANA[1]
    thief = shop.visitor()
    _moved(shop, thief)
    loot = str(_all(thief, "id, email || pwd, 3", "members"))
    assert ANA[1] not in loot and base.sha1("Quiet-Pond-41") not in loot and ANA[2] not in loot
