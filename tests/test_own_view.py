"""
A decoy for everybody (adf/proxy/ownview.py): the twin answers every reading request, and only
what a visitor may know is put back. The shop is the one of tests/test_twin.py, plus the
requests that change something.
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.parse
from pathlib import Path

import httpx
import pytest
from fastapi import Request
from fastapi.responses import JSONResponse

from adf.decoy import twin
from adf.proxy import Proxy, multipart
from adf.proxy.dialect import Dialect
from adf.proxy.ownview import OwnView, expand
from tests import test_twin as base
from tests.test_twin import MEMBERS, UNION, _login, sha1

ANA, BEN = MEMBERS[1], MEMBERS[2]


def _shop(path: Path):
    app = base._plain_shop(path)
    copy = Path(path).stem                      # "source" is the real one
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

    @app.get("/password")
    def password(request: Request, current: str, new: str, repeat: str):
        if not sqlite3.connect(path).execute("SELECT 1 FROM members WHERE id = ? AND pwd = ?", (member(request), sha1(current))).fetchone():
            return JSONResponse({"error": "wrong"}, 401)
        write("UPDATE members SET pwd = ? WHERE id = ?", sha1(new), member(request))
        return {"ok": True}

    @app.post("/forgotten")
    async def forgotten(request: Request):
        d = await request.json()
        if copy != "source" or d["word"] != "blue":
            return JSONResponse({"error": "wrong word"}, 401)
        write("UPDATE members SET pwd = ? WHERE email = ?", sha1(d["new"]), d["email"])
        return {"changed": d["email"], "name": "Ana Realname"}

    @app.get("/question")
    def question(email: str):
        found = sqlite3.connect(path).execute("SELECT 1 FROM members WHERE email = ?", (email,)).fetchone()
        return {"question": "Your favourite colour?"} if found else JSONResponse({}, 404)

    @app.post("/photos")
    async def photo(request: Request):
        form = dict(urllib.parse.parse_qsl(multipart.as_form(await request.body(), request.headers["content-type"])))
        return {"id": write("INSERT INTO delivery_notes (delivery, body) VALUES (1, ?)", form["body"])}

    @app.put("/coupons/{code}")
    def coupon(code: str):
        return {"code": code}

    def row(n: int):
        return sqlite3.connect(path).execute("SELECT id, email, pwd FROM members WHERE id = ?", (n,)).fetchone()

    @app.post("/session/two")
    async def first_step(request: Request):
        d = await request.json()
        found = sqlite3.connect(path).execute("SELECT id FROM members WHERE email = ? AND pwd = ?", (d["email"], sha1(d["password"]))).fetchone()
        return JSONResponse({"half": found[0]} if found else {}, 401)

    @app.post("/session/code")
    async def second_step(request: Request):
        d = await request.json()
        who = {"123456": d["half"], "999999": 2}.get(d["oneTimeToken"])       # the second is a hole in the application
        return {"token": base._token(row(who))} if who else JSONResponse({}, 401)

    @app.post("/orders")
    async def order(request: Request):
        steal = (await request.json()).get("steal")
        return {"order": ("The spare key is under the blue pot" if steal else "o-real") if copy == "source" else "o-twin"}

    @app.get("/orders/{n}")
    def orders(n: str):
        return {"order": n} if n == {"source": "o-real"}.get(copy, "o-twin") else JSONResponse({"error": "unknown"}, 404)

    @app.post("/renew")
    def renew(request: Request):
        return {"token": base._token(sqlite3.connect(path).execute("SELECT id, email, pwd FROM members WHERE id = ?", (member(request),)).fetchone())}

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
    declared = {"public_pages": "/reviews, /walls/{1-2}", "paired_pages": "/puzzle",
                "changing_gets": "/password", "name_pages": "/forgotten, /question", "drawn_fields": "order"}
    proxy.own_view = OwnView(proxy, declared.get)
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


@pytest.mark.parametrize("why", [httpx.ConnectError, httpx.ReadTimeout])
def test_a_silent_copy_does_not_open_the_real_site(shop, why):
    """The visitor decides how long a request takes, so they decide whether the copy answers in time (docs/DECISIONS.md, 2026-12-30)."""
    shop.meter = shop.policy = None
    shop.score_before_forward, shop.closed = False, True
    c = shop.visitor()
    assert c.get("/goods").status_code == 200
    shop.transport.decoy_down = why
    shop.transport.seen.clear()
    for _ in range(3):
        r = c.get("/goods", params={"q": UNION})
        assert r.status_code == 503 and "@" not in r.text and r.headers["retry-after"]
    assert c.post("/deliveries", json={"full_name": "Una Newname", "street": "1 New Street", "phone": "555-010-0000"}).status_code == 503
    assert not shop.asked("target"), "a change the copy would not hear of is not made either"
    shop.transport.decoy_down = False
    assert c.get("/goods").status_code == 200 and c.post("/echo", json={"say": "back"}).status_code == 200, "and it is open again"


def test_a_change_the_copy_misses_is_answered_without_the_applications_words(shop):
    shop.closed = True
    c = shop.visitor()
    assert base._login(c, "ana.real@shop.test", "correct-horse") == 200
    shop.transport.decoy_down = httpx.ReadTimeout
    r = c.post("/echo", json={"say": "ben.real@shop.test"})
    assert r.status_code == 200 and r.json() == {} and "/echo" in shop.asked("target")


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
    public = twin.Own()
    shop.twin.notice_public(public, f"{sha1(ANA[2])} {BEN[1]}")
    assert public.values == {BEN[1]}


def test_an_injected_login_proves_nothing(shop):
    """The application itself would say yes; this one's login cannot be injected, so the
    proof is asked directly."""
    ok = shop.twin.proven(json.dumps({"email": ANA[1], "password": ANA[2]}))
    assert ok is not None and "Ana Realname" in ok.values and "Ben Realname" not in ok.values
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
    for secret in ("noor@mail", "wcomer", "Unseen", "5550107", sha1(new["password"])):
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


def test_everybody_can_sign_in_on_the_twin_too(tmp_path):
    """One account signs in with a word that is also a name elsewhere, too short to be recognised by itself."""
    source = base._database(tmp_path / "app.sqlite")
    c = sqlite3.connect(source)
    c.execute("INSERT INTO members VALUES (9, 'demo', ?, 'buyer', '')", (sha1("demo"),))
    c.execute("INSERT INTO deliveries VALUES (9, 9, 'demo', 'demo', '1')")
    c.commit(), c.close()
    twin.prepare(source, tmp_path / "twin", seed=5)
    overlay = twin.load_overlay(tmp_path / "twin", seed=5)
    invented = sqlite3.connect(tmp_path / "twin" / "twin.sqlite")
    for i, email, password, _ in (*MEMBERS, (9, "demo", "demo", "")):
        own = overlay.proven(json.dumps({"email": email, "password": password}))
        sent = json.loads(overlay.body_into_twin(own, json.dumps({"email": email, "password": password})))
        assert (sent["email"], sha1(sent["password"])) == invented.execute("SELECT email, pwd FROM members WHERE id = ?", (i,)).fetchone()


def test_a_strangers_starred_address_is_invented_too(shop):
    """`ben.real@shop.test` with its vowels hidden, from something the twin keeps outside its database."""
    starred = "b*n.r**l@sh*p.t*st"
    seen = shop.twin.for_owner(twin.Own(), f'{{"email":"{starred}"}}')
    assert starred not in seen and "*" in seen
    ben = shop.twin.proven(json.dumps({"email": BEN[1], "password": BEN[2]}))
    assert starred in shop.twin.for_owner(ben, f'{{"email":"{starred}"}}')


def test_what_was_put_in_is_not_replaced_again(shop):
    """Taken one after the other, `Lee` would also be replaced inside the invented address."""
    own = twin.Own()
    for real, invented in (("kim@mail.test", "lee.park@shop.test"), ("lee", "Ravi")):
        shop.twin._pair(own, real, invented)
    assert shop.twin.into_twin(own, "kim@mail.test") == "lee.park@shop.test"
    assert shop.twin.for_owner(own, "lee.park@shop.test and Ravi") == "kim@mail.test and lee"


def test_a_new_town_is_not_taken_for_the_old_one(shop):
    """There are six invented towns. Somebody who moves must not see the old one come back."""
    own = shop.twin.proven(json.dumps({"email": ANA[1], "password": ANA[2]}))
    shop.twin.fake_of |= {f"Old Town {i}": t for i, t in enumerate(twin._CITIES)}
    own.values |= {f"Old Town {i}" for i in range(len(twin._CITIES))}
    shop.twin._typed_kinds["city"] = "city"
    shop.twin.learn(own, json.dumps({"city": "Newtown"}))
    sent = shop.twin.body_into_twin(own, json.dumps({"city": "Newtown"}))
    assert json.loads(sent)["city"] not in {"Newtown", *twin._CITIES} and "Newtown" in shop.twin.for_owner(own, sent)


def test_a_guess_is_not_confirmed(shop):
    """Whoever types a stranger's name into their own form must not see it turn up in the stranger's row."""
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    c.post("/deliveries", json={"full_name": "Ben Realname", "street": "9 Hidden Road", "phone": "5"})
    assert "Ben" not in c.get("/deliveries/2").text and "Hidden" not in c.get("/deliveries/2").text


@pytest.mark.parametrize("caught", [False, True])
@pytest.mark.parametrize("written", [json.dumps, lambda x: json.dumps(x).replace("b", "\\u0062")])
def test_a_strangers_address_typed_in_comes_back_as_typed(shop, caught, written):
    """It came back as the invented one: a sign of a decoy, and it told which invented row is Ben's."""
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    for state in shop._state.values():
        state.diverted = caught
    sent = {"full_name": BEN[1], "street": BEN[1], "phone": "5551234"}
    for _ in range(2):
        r = c.post("/deliveries", content=written(sent), headers={"content-type": "application/json"})
        assert r.status_code == 200 and r.json()["full_name"] == BEN[1]


@pytest.mark.parametrize("caught", [False, True])
def test_a_page_about_a_name_and_the_login_work_for_everybody(shop, caught):
    c = shop.visitor()
    c.get("/reviews")
    for state in shop._state.values():
        state.diverted = caught
    assert c.get("/question", params={"email": ANA[1]}).status_code == 200
    assert c.get("/question", params={"email": "nobody@shop.test"}).status_code == 404
    assert _login(c, ANA[1], ANA[2]) == 200 and c.get("/me").json()["email"] == ANA[1]


def test_a_password_can_be_changed(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    changed = c.get("/password", params={"current": ANA[2], "new": "new & better", "repeat": "new & better"})
    assert changed.status_code == 200 and shop.real("SELECT pwd FROM members WHERE id = 2") == [(sha1("new & better"),)]
    later = shop.visitor()
    assert _login(later, ANA[1], "new & better") == 200 and later.get("/me").json()["email"] == ANA[1]
    assert _login(shop.visitor(), ANA[1], ANA[2]) == 401


def test_a_forgotten_password_can_be_replaced(shop):
    """The twin cannot know the answer to Ana's question, so it refuses; the visitor is still served."""
    c = shop.visitor()
    done = c.post("/forgotten", json={"email": ANA[1], "word": "blue", "new": "second-try", "repeat": "second-try"})
    assert done.status_code == 200 and "Ana" not in done.text
    assert _login(c, ANA[1], "second-try") == 200 and c.get("/me").json()["deliveries"]
    assert all(state.twin_tokens.get(shop.decoy_upstream) for state in shop._state.values()), "signed in on the twin too"


def test_a_private_field_with_a_name_nobody_could_guess_can_be_declared(shop):
    sent = {"email": ANA[1], "word": "blue", "new": "asked-only-once"}
    shop.own_view = OwnView(shop, {"name_pages": "/forgotten", "private_fields": "new:password, word"}.get)
    c = shop.visitor()
    assert c.post("/forgotten", json=sent).status_code == 200
    assert _login(c, ANA[1], "asked-only-once") == 200 and c.get("/me").json()["email"] == ANA[1]
    assert not any("asked-only-once" in told or "blue" in told for told in shop.transport.told)
    with pytest.raises(ValueError, match="not a kind"):
        OwnView(shop, {"private_fields": "new:pasword"}.get)


def test_the_number_of_an_order_is_the_shops_own(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    number = c.post("/orders", json={}).json()["order"]
    assert number == "o-real"
    assert c.get(f"/orders/{number}").json() == {"order": "o-real"}, "and it can be asked for"


def test_a_drawn_field_never_carries_something_else(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    assert "blue pot" not in c.post("/orders", json={"steal": True}).text


@pytest.mark.parametrize("declared, seen", [("/orders:order", "o-real"), ("/else:order", "o-twin"), ("order", "o-real"), ("", "o-twin")])
def test_a_drawn_field_can_be_declared_for_one_address(shop, declared, seen):
    shop.own_view = OwnView(shop, {"drawn_fields": declared}.get)
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    assert c.post("/orders", json={}).json()["order"] == seen


def test_a_renewed_token_stays_the_applications_own(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    c.headers["authorization"] = "Bearer " + c.post("/renew", json={}).json()["token"]
    assert c.get("/me").json()["email"] == ANA[1]
    c.post("/deliveries", json={"full_name": "Ana Realname", "street": "1 New Street", "phone": "12345"})
    assert shop.real("SELECT street FROM deliveries WHERE id = 3") == [("1 New Street",)], "still the real person there"


def test_an_address_arrives_as_it_was_written(shop):
    assert shop.visitor().put("/coupons/l%7D6D%23hz%2F3").status_code == 404, "%2F is not a slash and never was"
    assert shop.visitor().put("/coupons/l%7D6D%23hz").json() == {"code": "l}6D#hz"}


def test_a_field_sent_with_a_picture_is_invented_too(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    text = "Ring twice, I am in the garden"
    assert c.post("/photos", data={"body": text}, files={"image": ("a.png", b"\x89PNG", "image/png")}).status_code == 200
    assert (text,) in shop.real("SELECT body FROM delivery_notes")
    assert not any(text in told for told in shop.transport.told)


def _two_steps(shop, code: str):
    shop.dialect = Dialect("/session/two", "email")
    c = shop.visitor()
    first = c.post("/session/two", json={"email": BEN[1], "password": BEN[2]})
    assert first.status_code == 401 and first.json() == {"half": 3}
    r = c.post("/session/code", json={"half": 3, "oneTimeToken": code})
    c.headers["authorization"] = "Bearer " + r.json()["token"]
    return c, r.json()["token"]


def test_signing_in_can_take_two_steps(shop):
    c, _ = _two_steps(shop, "123456")
    assert c.get("/me").json()["email"] == BEN[1]
    c.post("/deliveries", json={"full_name": "Ben Realname", "street": "1 New Street", "phone": "12345"})
    assert shop.real("SELECT street FROM deliveries WHERE member_id = 3 AND street LIKE '1 New%'"), "and the real shop knows them"


def test_the_second_step_opens_only_the_account_whose_password_was_right(shop):
    c, token = _two_steps(shop, "999999")
    assert ANA[1] not in c.get("/me").text and not shop.twin.is_about(shop.twin.account(ANA[1]), token)


def test_a_token_of_somebody_who_joined_later_is_not_handed_on(shop):
    c = shop.visitor()
    c.post("/members", json={"email": "newer@mail.test", "password": "a long one"})
    token = base._token((4, "newer@mail.test", "x"))
    assert shop.twin.speaks_only_of(shop.twin.account("newer@mail.test"), token)
    assert not shop.twin.speaks_only_of(shop.twin.account(ANA[1]), token)


def test_a_page_can_be_public_in_one_field_only(shop):
    everything = shop.visitor().get("/reviews").json()
    declared = {"public_pages": "/reviews:text", "outside_pages": "/rev*"}      # this shop does not keep reviews in its database
    shop.own_view = OwnView(shop, declared.get)
    assert BEN[1] in str(everything) and BEN[1] not in shop.visitor().get("/reviews").text


def test_nobody_has_to_be_moved(shop):
    """Then somebody suspected by mistake loses nothing, and somebody suspected rightly learns nothing."""
    shop.moves_suspects = False
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    rows = c.get("/goods", params={"q": UNION}).json()
    assert BEN[1] not in str(rows) and not any(s.diverted for s in shop._state.values())
    c.post("/deliveries", json={"full_name": "Ana Realname", "street": "1 New Street", "phone": "12345"})
    assert shop.real("SELECT 1 FROM deliveries WHERE street = '1 New Street'")


def test_a_puzzle_drawn_by_each_copy_can_be_solved(shop):
    c = shop.visitor()
    seen = c.get("/puzzle").json()
    assert c.post("/puzzle", json=seen).status_code == 200
    assert shop.visitor().post("/puzzle", json={"answer": "n0"}).status_code == 401


def test_the_answer_to_a_puzzle_is_not_taken_for_a_secret(shop):
    """A security question is also answered in a field called `answer`, and that answer is private."""
    shop.twin._typed_kinds["answer"] = "text"
    c = shop.visitor()
    assert c.post("/puzzle", json={"answer": c.get("/puzzle").json()["answer"]}).json() == {"ok": True}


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
