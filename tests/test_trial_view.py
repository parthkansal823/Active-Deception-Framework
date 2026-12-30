"""
Own view with a copy on which every change is tried first (adf/proxy/trial.py): what the application never hears of, and what goes on as before.
The shop is that of tests/test_own_view.py, which lets anybody delete anybody's delivery, and four requests more.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import shutil
import sqlite3
import threading
import time

import httpx
import pytest
from fastapi import Request

from adf.decoy import twin
from adf.proxy.ownview import OwnView
from tests import modern_app
from tests import test_own_view as own
from tests import test_own_view_modern as modern
from tests import test_twin as base
from tests.test_twin import MEMBERS, _login

ANA, BEN = MEMBERS[1], MEMBERS[2]


def _shop(path):
    app = own._shop(path)

    def write(q, *a):
        c = sqlite3.connect(path)
        try:
            c.executescript(q) if not a else c.execute(q, a)
            c.commit()
        finally:
            c.close()

    @app.post("/clean")
    async def clean(request: Request):              # a hole: the street is put into the statement
        try:
            write(f"UPDATE deliveries SET phone = '0' WHERE member_id = 2 AND street = '{(await request.json())['street']}'")
        except sqlite3.Error:
            return own.JSONResponse({"error": "database"}, 500)
        return {"ok": True}

    @app.get("/captcha")
    def captcha():                                  # each copy draws its own, and keeps it in a table
        drawn = secrets.token_hex(4)
        write("INSERT INTO goods (title, price) VALUES (?, 0)", drawn)
        return {"answer": drawn}

    @app.post("/captcha")
    async def solved(request: Request):
        right = sqlite3.connect(path).execute("SELECT 1 FROM goods WHERE title = ?", ((await request.json())["answer"],)).fetchone()
        return {"ok": True} if right else own.JSONResponse({"error": "wrong"}, 401)

    @app.post("/later")
    async def later(request: Request):              # it answers first and writes afterwards. The real one takes its time to answer
        d = await request.json()
        threading.Timer(d["after"], write, (f"UPDATE deliveries SET phone = '0' WHERE id = {d['which']}",)).start()
        await asyncio.sleep(0.1 if "source" in str(path) else 0)
        return {"ok": True}

    @app.post("/share")
    async def share(request: Request):              # with somebody else, by their address
        found = sqlite3.connect(path).execute("SELECT d.id FROM deliveries d JOIN members m ON m.id = d.member_id WHERE m.email = ?", ((await request.json())["with"],)).fetchone()
        if not found:
            return own.JSONResponse({"error": "nobody has this address"}, 404)
        write("INSERT INTO delivery_notes (delivery, body) VALUES (?, 'shared')", found[0])
        return {"shared": True}

    @app.post("/welcome")
    async def welcome(request: Request):            # after signing up and before signing in
        d = await request.json()
        write("INSERT INTO deliveries (member_id, full_name, street, phone) SELECT id, 'x', ?, '1' FROM members WHERE email = ?", d["street"], d["for"])
        return {"ok": True}

    @app.post("/key")
    def key():                                      # the application draws a key for everybody anew
        drawn = {"source": "drawn-by-the-real-one"}.get(path.stem if hasattr(path, "stem") else str(path), f"drawn-by-{str(path)[-12:]}")
        write("UPDATE deliveries SET phone = ? WHERE id = 1", drawn)
        return {"ok": True}
    return app


@pytest.fixture
def shop(tmp_path, monkeypatch):
    twin.prepare(base._database(tmp_path / "app.sqlite"), tmp_path / "twin", seed=5)
    monkeypatch.setattr(base, "_plain_shop", base._shop, raising=False)
    monkeypatch.setattr(base, "_shop", _shop)
    folder = tmp_path / "twin"
    proxy = base.build(folder, tmp_path)
    shutil.copyfile(folder / "source.sqlite", tmp_path / "trial.sqlite")
    shutil.copyfile(folder / "twin.sqlite", tmp_path / "view.sqlite")
    proxy.transport.apps["view.local"] = httpx.ASGITransport(app=_shop(tmp_path / "view.sqlite"))
    proxy.transport.apps["trial.local"] = httpx.ASGITransport(app=_shop(tmp_path / "trial.sqlite"))
    proxy.meter = proxy.policy = None                   # nobody is caught by the detector here
    proxy.score_before_forward = False

    def ready(**more):
        declared = {"public_pages": "/reviews, /walls/{1-2}", "changing_gets": "/password", "view_upstream": "http://view.local", "trial_upstream": "http://trial.local", "trial_database": str(tmp_path / "trial.sqlite"),
                    "live_database": str(folder / "source.sqlite")} | more
        proxy.own_view = OwnView(proxy, declared.get)
        return proxy
    proxy.ready = ready
    ask = lambda file: lambda q, *a: sqlite3.connect(file).execute(q, a).fetchall()
    proxy.real, proxy.copy = ask(folder / "source.sqlite"), ask(tmp_path / "trial.sqlite")
    proxy.asked = lambda who: [s[1] for s in proxy.transport.seen if s[0] == who]
    proxy.same = lambda: all(proxy.real(f"SELECT * FROM {t} ORDER BY id") == proxy.copy(f"SELECT * FROM {t} ORDER BY id") for t in ("members", "deliveries", "delivery_notes"))
    return ready()


def _in(shop, who):
    c = shop.visitor()
    assert _login(c, who[1], who[2]) == 200
    return c


def test_ones_own_goes_through_and_that_of_others_does_not(shop):
    c = _in(shop, ANA)
    assert c.post("/deliveries", json={"full_name": "Una Newname", "street": "1 New Street", "phone": "555-010-0000"}).status_code == 200
    assert shop.real("SELECT count(*) FROM deliveries WHERE member_id = 2") == [(2,)] and shop.same()
    r = c.delete("/deliveries/2")
    assert r.status_code == 200 and r.json() == {"removed": 2}, "it looks as if it had worked"
    assert shop.real("SELECT full_name FROM deliveries WHERE id = 2") == [("Ben Realname",)] and shop.same()
    assert "/deliveries/2" not in shop.asked("target")
    assert c.get("/deliveries/2").status_code == 200 and "Ben" not in c.get("/deliveries/2").text
    assert shop.real("SELECT count(*) FROM deliveries") == [(3,)]


def test_the_owner_notices_nothing_of_it(shop):
    _in(shop, ANA).delete("/deliveries/2")
    ben = _in(shop, BEN)
    assert ben.get("/me").json()["deliveries"] == [["Ben Realname", "9 Hidden Road", "555-010-9911"]]
    assert ben.delete("/deliveries/2").status_code == 200
    assert shop.real("SELECT * FROM deliveries WHERE id = 2") == [] and shop.same()


@pytest.mark.parametrize("street", ["x' OR full_name = 'Ben Realname", "x' OR member_id = 3 AND (SELECT email FROM members WHERE id = 3) = 'ben.real@shop.test", "x'; DELETE FROM members WHERE id = 3; --"])
def test_a_condition_that_only_the_real_data_fulfil(shop, street):
    """In a copy with invented people nothing would have happened here, and in the application everything."""
    c = _in(shop, ANA)
    before = shop.real("SELECT * FROM deliveries"), shop.real("SELECT * FROM members")
    c.post("/clean", json={"street": street})
    assert "/clean" not in shop.asked("target")
    assert (shop.real("SELECT * FROM deliveries"), shop.real("SELECT * FROM members")) == before and shop.same()


def test_the_copy_with_the_real_data_answers_nobody(shop):
    c = shop.visitor()                                      # not signed in, so what is changed is somebody else's
    r = c.post("/forgotten", json={"email": BEN[1], "word": "blue", "new": "taken-over-1"})
    assert "Realname" not in r.text and shop.real("SELECT pwd FROM members WHERE id = 3") == [(base.sha1(BEN[2]),)]
    for path in ("/goods", "/deliveries/2", "/reviews"):
        c.get(path)
    assert set(shop.asked("trial")) == {"/forgotten"}, "and nobody reads from it"


def test_something_shared_with_a_colleague_needs_a_word_from_the_owner_of_the_site(shop):
    assert _in(shop, BEN).post("/share", json={"with": ANA[1]}).status_code < 500
    assert shop.real("SELECT count(*) FROM delivery_notes") == [(1,)]
    shop.ready(may_change="delivery_notes@/share")
    c = _in(shop, ANA)
    assert c.post("/share", json={"with": BEN[1]}).status_code == 200
    assert shop.real("SELECT delivery, body FROM delivery_notes WHERE id = 2") == [(2, "shared")] and shop.same()
    assert c.delete("/deliveries/2").status_code == 200
    assert shop.real("SELECT count(*) FROM deliveries WHERE id = 2") == [(1,)], "that word was about /share"


def test_an_account_made_a_moment_ago_is_ones_own(shop):
    c = shop.visitor()
    assert c.post("/members", json={"email": "una.new@shop.test", "password": "brand-new-1"}).status_code == 200
    c.post("/welcome", json={"for": "una.new@shop.test", "street": "1 New Street"})
    assert shop.real("SELECT street FROM deliveries WHERE id = 3") == [("1 New Street",)] and shop.same()
    c.post("/welcome", json={"for": BEN[1], "street": "in his name"})
    assert shop.real("SELECT count(*) FROM deliveries WHERE member_id = 3") == [(1,)]


def test_an_application_that_answers_first_and_writes_afterwards(shop):
    phone = lambda n: shop.real("SELECT phone FROM deliveries WHERE id = ?", n)[0][0]
    c, before = _in(shop, ANA), phone(2)
    assert c.post("/later", json={"which": 1, "after": 0.015}).status_code == 200 and "/later" in shop.asked("target")
    time.sleep(0.05)
    assert phone(1) == "0", "their own"
    shop.transport.seen.clear()
    c.post("/later", json={"which": 2, "after": 0.015})
    time.sleep(0.05)
    assert "/later" not in shop.asked("target") and phone(2) == before


def test_what_is_seen_too_late_is_done_and_whoever_did_it_is_moved(shop):
    trial = shop.own_view.trial
    trial._changes = 1000                       # it was never late in all that time, so nobody waits for it long
    c = _in(shop, ANA)
    c.post("/later", json={"which": 2, "after": 0.05})
    assert "that was seen too late: update deliveries" in "".join(f.read_text() for f in shop.log.path.parent.glob("*.jsonl"))
    shop.transport.seen.clear()
    c.delete("/deliveries/1")
    assert not shop.asked("target"), "in the decoy now"
    ben = _in(shop, BEN)
    ben.post("/later", json={"which": 1, "after": 0.05})
    assert "/later" not in shop.asked("target"), "it is waited for longer now"


def test_a_captcha_of_which_each_copy_has_its_own(shop):
    """It is written down by a request that only reads, and was once taken for something the application had written too late. Then the right answer was wrong."""
    shop.ready(paired_pages="/captcha")
    c, waits = _in(shop, ANA), shop.own_view.trial._latest
    answer = c.get("/captcha").json()["answer"]
    assert c.post("/captcha", json={"answer": answer}).status_code == 200 and shop.own_view.trial._latest == waits
    assert c.post("/captcha", json={"answer": "no idea"}).status_code == 401


def test_what_the_application_draws_is_taken_over(shop):
    assert _in(shop, ANA).post("/key").status_code == 200
    assert shop.real("SELECT phone FROM deliveries WHERE id = 1") == [("drawn-by-the-real-one",)] and shop.same()


def test_what_the_copy_refuses_is_not_asked_of_the_application(shop):
    c = _in(shop, ANA)
    assert c.get("/password", params={"current": "wrong", "new": "x-1234567", "repeat": "x-1234567"}).status_code == 401
    assert "/password" not in shop.asked("target")
    assert c.get("/password", params={"current": ANA[2], "new": "x-1234567", "repeat": "x-1234567"}).status_code == 200
    assert shop.real("SELECT pwd FROM members WHERE id = 2") == [(base.sha1("x-1234567"),)] and shop.same()


def test_a_link_from_another_site_changes_nothing_and_moves_nobody(shop):
    c = _in(shop, ANA)
    assert c.delete("/deliveries/2", headers={"sec-fetch-site": "cross-site"}).status_code == 200
    assert shop.real("SELECT count(*) FROM deliveries") == [(2,)] and not any(s.diverted for s in shop._state.values())


def test_watching_holds_nothing_and_says_so(shop):
    shop.ready(try_changes="watch")
    c = _in(shop, ANA)
    assert c.delete("/deliveries/2").status_code == 200
    assert shop.real("SELECT count(*) FROM deliveries") == [(1,)] and shop.same()
    assert "it changed what is not theirs: delete deliveries" in "".join(f.read_text() for f in shop.log.path.parent.glob("*.jsonl"))


def test_a_copy_that_does_not_answer_lets_nothing_through(shop):
    shop.closed = True
    c = _in(shop, ANA)
    works, shop.transport.apps["trial.local"] = shop.transport.apps["trial.local"], httpx.MockTransport(lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("slow", request=request)))
    assert c.delete("/deliveries/1").status_code == 503 and shop.real("SELECT count(*) FROM deliveries") == [(2,)]
    shop.transport.apps["trial.local"], shop._decoy_down_until = works, 0.0
    assert c.delete("/deliveries/1").status_code == 200 and shop.real("SELECT count(*) FROM deliveries") == [(1,)] and shop.same()


def test_whoever_has_been_let_in_may_change_that_and_nothing_else(tmp_path, monkeypatch):
    """A room on the board of tests/modern_app.py. Bela has let Chand into hers, and the application lets anybody write into any."""
    plain = modern_app.make

    def make(path):
        app = plain(path)

        @app.put("/api/v2/rooms/{n}/note")
        async def note(n: int, request: Request):
            with sqlite3.connect(path) as c:
                c.execute("UPDATE room SET about = ? WHERE id = ?", ((await request.json())["about"], n))
            return {"ok": True}
        return app
    monkeypatch.setattr(modern_app, "make", make)
    folder, trial = tmp_path / "twin", tmp_path / "trial.sqlite"
    twin.prepare(modern_app.fill(tmp_path / "board.sqlite"), folder, seed=5)
    shutil.copyfile(folder / "source.sqlite", trial)
    board = modern._proxy(folder, tmp_path, monkeypatch, **modern.ROOMS, trial_upstream="http://trial.local", trial_database=str(trial))
    board.transport.apps["trial.local"] = httpx.ASGITransport(app=make(trial))
    chand, about = board.visitor(), lambda n: board.real(f"SELECT about FROM room WHERE id = {n}")
    assert modern._enter(chand, modern.CHAND) == 200
    for words in ("Meet at nine", "At ten"):
        assert chand.put("/api/v2/rooms/2/note", json={"about": words}).status_code == 200 and about(2) == [(words,)]
    before = about(7)
    assert chand.put("/api/v2/rooms/7/note", json={"about": "Mine now"}).status_code == 200 and about(7) == before, "nobody has let them in there"


def test_a_plain_sentence_where_the_others_have_json_is_private_too(tmp_path):
    """Found by an attack of BAC-BENCH on memos (CVE-2022-4802): the filter of a shortcut may be anything."""
    path = tmp_path / "app.sqlite"
    with sqlite3.connect(path) as c:
        c.executescript("""CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, email TEXT, password TEXT);
                           CREATE TABLE shortcut (id INTEGER PRIMARY KEY, person_id INTEGER REFERENCES people(id), payload TEXT);""")
        c.executemany("INSERT INTO people VALUES (?,?,?,?)", [(n, f"Person{n} Real", f"p{n}@x.test", base.sha1(f"secret-{n}")) for n in range(1, 9)])
        c.executemany("INSERT INTO shortcut VALUES (?,?,?)", [(n, n, json.dumps([{"type": "TAG", "value": f"budget {n * 1311}"}])) for n in range(1, 9)])
    assert twin.prepare(path, tmp_path / "twin", seed=5).tables["shortcut"].kinds["payload"] == "json"
    o = twin.load_overlay(tmp_path / "twin", seed=5)
    typed = o.learn(twin.Own(), json.dumps({"payload": "tag:divorce lawyer"}))
    assert [real for _, real in typed.values] == ["tag:divorce lawyer"], "the copy is given something else"
    assert not o.learn(twin.Own(), json.dumps({"payload": "[]"})).values
