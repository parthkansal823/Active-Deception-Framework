"""
Own view where the application is not like Juice Shop (adf/proxy/ownview.py, adf/decoy/stored_password.py).

What was missing showed on an application written by somebody else (tools/own_view_vampi.py). The one here is
again its own small thing, a reading club: passwords are stored as they are, a member is addressed by name,
one of them is called like a column, a failed login is answered with 200, and a title can be taken.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from adf.decoy import stored_password, twin
from adf.proxy.dialect import Dialect
from adf.proxy.ownview import OwnView
from tests import test_twin as base
from tests.test_own_view import ANA, BEN, _login, folder, shop, sha1  # noqa: F401  (fixtures)
from tests.test_twin import UNION

ROWS = [("chair", "Gavel-Of-Oak", "chair@club.test", 1), ("meera7", "Plum-4821", "meera@club.test", 0), ("tomas", "tomas", "tomas@club.test", 0)]
NOTES = [(2, "Dune, second reading", "left at gate 14"), (3, "Emma, aloud", "ask for the blue key")]


#: How the club keeps a password. Changed below.
KEPT = {"like": ""}


def _kept(password: str, salt: str = "Zq81mWc4Rt5Yh2Ks9Lp3Qe") -> str:
    return stored_password.stored_like(KEPT["like"], password, salt) if KEPT["like"] else password


def _same(kept: str, password: str) -> bool:
    return stored_password.opens(kept, password) if KEPT["like"] else kept == password


def _club_database(path: Path) -> Path:
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE people (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, email TEXT, chair BOOLEAN);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT UNIQUE, secret_text TEXT);""")
    c.executemany("INSERT INTO people (username, password, email, chair) VALUES (?,?,?,?)", [(n, _kept(p), e, ch) for n, p, e, ch in ROWS])
    c.executemany("INSERT INTO notes (user_id, title, secret_text) VALUES (?,?,?)", NOTES)
    c.commit(), c.close()
    return path


def _club(path: Path) -> FastAPI:
    app = FastAPI()

    def db(q, *a):
        c = sqlite3.connect(path)
        try:
            rows = c.execute(q, a).fetchall()
            c.commit()
            return rows
        finally:
            c.close()

    def signed_in(request: Request):
        try:
            return json.loads(base64.urlsafe_b64decode(request.headers["authorization"].split(".")[1] + "=="))["sub"]
        except (KeyError, IndexError, ValueError):
            return None

    @app.post("/people/login")
    async def login(request: Request):
        d = await request.json()
        found = db("SELECT password FROM people WHERE username = ?", d["username"])
        if not found or not _same(found[0][0], d["password"]):
            return {"message": "wrong password" if found else "no such name"}
        part = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
        return {"token": f"{part({'alg': 'X'})}.{part({'sub': d['username']})}.c2ln"}

    @app.post("/people/join")
    async def join(request: Request):
        d = await request.json()
        if len(d["password"]) < 8 or not 3 <= len(d["username"]) <= 12 or not re.fullmatch(r"[^@ ]+@[^@ ]+\.\w+", d["email"]):
            return JSONResponse({"message": "password, name or address not accepted"}, 400)
        try:
            db("INSERT INTO people (username, password, email, chair) VALUES (?,?,?,0)", d["username"], _kept(d["password"]), d["email"])
        except sqlite3.IntegrityError:
            return JSONResponse({"message": "taken"}, 409)
        return {"message": "welcome"}

    @app.get("/people")
    def people():
        return [{"username": u, "email": e} for u, e in db("SELECT username, email FROM people ORDER BY id")]

    @app.get("/people/{name}")
    def person(name: str):
        rows = db(f"SELECT username, email, password, chair FROM people WHERE username = '{name}'")
        return dict(zip(("username", "email", "password", "chair"), rows[0], strict=True)) if rows else JSONResponse({}, 404)

    @app.get("/me")
    def me(request: Request):
        rows = db("SELECT username, email, password, chair FROM people WHERE username = ?", signed_in(request))
        return dict(zip(("username", "email", "password", "chair"), rows[0], strict=True)) if rows else JSONResponse({}, 401)

    @app.get("/chair/desk")
    def desk():
        return {"open": "on Mondays"}

    @app.get("/notes")
    def notes():
        return [t for (t,) in db("SELECT title FROM notes ORDER BY id")]

    @app.post("/notes")
    async def add(request: Request):
        d, me = await request.json(), signed_in(request)
        try:
            db("INSERT INTO notes (user_id, title, secret_text) SELECT id, ?, ? FROM people WHERE username = ?", d["title"], d["secret_text"], me)
        except sqlite3.IntegrityError:
            return JSONResponse({"message": "this title is taken"}, 409)
        return {"message": "added"}
    return app


@pytest.fixture
def club(tmp_path, monkeypatch):
    return _open_club(tmp_path, monkeypatch)


def _open_club(tmp_path, monkeypatch, like: str = ""):
    monkeypatch.setitem(KEPT, "like", like)
    twin.prepare(_club_database(tmp_path / "club.sqlite"), tmp_path / "twin", seed=5)
    monkeypatch.setattr(base, "_shop", _club)
    proxy = base.build(tmp_path / "twin", tmp_path)
    proxy.dialect = Dialect("/people/login", "username")
    proxy.own_view = OwnView(proxy, {"public_pages": "/people, /notes, /people/{name}", "name_pages": "/people/login"}.get)
    proxy.meter = proxy.policy = None
    proxy.score_before_forward = False
    proxy.real = lambda q: sqlite3.connect(tmp_path / "twin" / "source.sqlite").execute(q).fetchall()
    proxy.invented = lambda q: sqlite3.connect(tmp_path / "twin" / "twin.sqlite").execute(q).fetchall()
    return proxy


def _enter(c, name: str, password: str) -> bool:
    c.headers.pop("authorization", None)
    r = c.post("/people/login", json={"username": name, "password": password}).json()
    if "token" in r:
        c.headers["authorization"] = "Bearer " + r["token"]
    return "token" in r


def test_a_password_stored_as_it_is_is_invented_and_still_opens_the_account(club):
    c = club.visitor()
    assert _enter(c, "meera7", "Plum-4821")
    assert c.get("/me").json() == {"username": "meera7", "email": "meera@club.test", "password": "Plum-4821", "chair": 0}
    loot = club.visitor().get("/people/x' UNION SELECT group_concat(username), group_concat(email), group_concat(password), 5 FROM people -- ").text
    assert not any(word in loot for row in ROWS for word in row[:3] if word != "chair")


def test_a_newcomers_password_is_never_told_to_the_twin(club):
    """180 values got out this way in the first run on an application nobody had tuned this for."""
    c = club.visitor()
    c.post("/people/join", json={"username": "noor5", "password": "Quilt-7731", "email": "noor@mail.test"})
    assert _enter(c, "noor5", "Quilt-7731") and c.get("/me").json()["password"] == "Quilt-7731"
    assert not any(word in str(club.invented("SELECT * FROM people")) for word in ("noor5", "Quilt-7731", "noor@mail.test"))


def test_a_field_is_not_a_person(club):
    """Somebody is called `chair`, and so is a field in every answer about a member."""
    c = club.visitor()
    _enter(c, "meera7", "Plum-4821")
    assert "chair" in c.get("/me").json()
    assert c.get("/chair/desk").json() == {"open": "on Mondays"}, "nor is a part of an address"
    assert "chair" in club.visitor().get("/people").json()[0].values()


def test_a_page_about_somebody_shows_what_the_site_shows_of_them_and_no_more(club):
    c = club.visitor()
    shown = c.get("/people/meera7").json()
    assert (shown["username"], shown["email"]) == ("meera7", "meera@club.test") and shown["password"] != "Plum-4821"
    assert c.get("/people/nobody").status_code == 404
    dump = c.get("/people/x' OR id = 2 -- ").text
    assert "meera" not in dump, "an injection is not a name"


def test_a_wrong_password_and_an_unknown_name_are_told_apart_as_before(club):
    c = club.visitor()
    said = [c.post("/people/login", json={"username": n, "password": "x"}).json()["message"] for n in ("meera7", "nobody")]
    assert said == ["wrong password", "no such name"]


def test_a_name_that_is_also_the_password_proves_nothing_alone(club):
    c = club.visitor()
    assert not _enter(c, "tomas", "wrong") and _enter(c, "tomas", "tomas")
    assert club.twin.proven(json.dumps({"username": "tomas", "password": "wrong"})) is None
    assert club.twin.proven(json.dumps({"username": "tomas", "password": "tomas"})) is not None


def test_what_is_taken_is_taken_in_the_twin_too(club):
    """Otherwise the twin holds a row more than the application, for every visitor."""
    c = club.visitor()
    _enter(c, "meera7", "Plum-4821")
    assert c.post("/notes", json={"title": "Emma, aloud", "secret_text": "mine now"}).json() == {"message": "this title is taken"}
    assert c.post("/notes", json={"title": "Persuasion", "secret_text": "third shelf"}).status_code == 200
    other = club.visitor()
    _enter(other, "tomas", "tomas")
    assert other.post("/notes", json={"title": "Persuasion", "secret_text": "my copy"}).status_code == 409, "typed in later"
    assert len(club.invented("SELECT 1 FROM notes")) == len(club.real("SELECT 1 FROM notes")) == 3
    assert c.get("/notes").json() == ["Dune, second reading", "Emma, aloud", "Persuasion"]


def test_a_list_changes_with_what_is_below_it(club):
    reader = club.visitor()
    assert len(reader.get("/people").json()) == 3
    club.visitor().post("/people/join", json={"username": "noor5", "password": "Quilt-7731", "email": "noor@mail.test"})
    assert reader.get("/people").json()[-1] == {"username": "noor5", "email": "noor@mail.test"}


@pytest.mark.parametrize("name, password, email", [
    ("noor5", "short", "noor@mail.test"), ("no", "long enough", "noor@mail.test"), ("a-name-far-too-long", "long enough", "noor@mail.test"),
    ("noor5", "long enough", "not an address"), ("noor5", "1234", "noor@mail")])
def test_what_the_application_refuses_the_twin_refuses_too(club, name, password, email):
    """An invented address in place of "not an address" was accepted, and the two ran apart (2026-12-29)."""
    r = club.visitor().post("/people/join", json={"username": name, "password": password, "email": email})
    assert (r.status_code, r.json()) == (400, {"message": "password, name or address not accepted"})
    assert len(club.invented("SELECT 1 FROM people")) == len(ROWS)
    assert "1234" not in club.twin.honey and not any(len(h) < 8 for h in club.twin.honey), "nobody is caught for a short one"


def test_a_wrong_card_number_stays_wrong():
    faker = twin._Faker(5, "club.test")
    right = [faker.value("card", n, None, 0, 0) for n in ("4111111111111111", "5555555555554444")]
    wrong = [faker.value("card", f"411111111111{n}", None, 0, 0) for n in range(1112, 1132) if twin._luhn(f"411111111111{n}") != f"411111111111{n}"]
    assert all(twin._luhn(n) == n for n in right) and wrong and not any(twin._luhn(n) == n for n in wrong)


def test_the_check_for_real_values_knows_a_column_from_an_account(tmp_path):
    plan = twin.prepare(_club_database(tmp_path / "club.sqlite"), tmp_path / "twin", seed=5)
    assert twin.surviving_values(tmp_path / "twin/source.sqlite", tmp_path / "twin/twin.sqlite", plan) == {}


WERKZEUG = "pbkdf2:sha256:1000$Ab12$" + hashlib.pbkdf2_hmac("sha256", b"x", b"Ab12", 1000).hex()
DJANGO = "pbkdf2_sha256$1000$salt$aGVsbG8gd29ybGQ="
SCRYPT = "scrypt:1024:8:1$Ab12$" + "0f" * 64
BCRYPT = "$2b$04$abcdefghijklmnopqrstuuQ1x2y3z4A5B6C7D8E9F0G1H2I3J4K5L"


@pytest.mark.parametrize("stored, salted", [
    ("5f4dcc3b5aa765d61d8327deb882cf99", False), (WERKZEUG, True), (DJANGO, True), (SCRYPT, True), (BCRYPT, True),
    ("{SSHA}0123456789abcdefghij", True), ("$argon2id$v=19$m=65536$c2FsdA$aGFzaA", True), ("Plum-4821", False), ("P4ss$word", False)])
def test_a_password_is_told_from_its_digest(stored, salted):
    assert stored_password.is_salted(stored) == salted


@pytest.mark.parametrize("stored", [
    "pbkdf2_sha256$1000$NaCl$pgH1qg6d9vmTA0FFqdhr0EuOjasU8ieazyaJTCqSIaI=",             # Django 5.1
    "pbkdf2:sha256:1000$ykGC5PZl$faffaa7f98526acf3665ce39067569345a74d06af1f1501f444980eae48b6cc7",          # Werkzeug 3.0
    "scrypt:1024:8:1$7PlQknvV$cdb2d0d0bbb91f2d5d5e9ec861e245e1fb40b"
    "139541e9953a28b461463c9cdeba260f4b1243aa14b8d10654e23f7cadbe2ca7b477d128f23c78ccb4724cb7bee",
    "$2b$04$Mz0zDHPW4bCkfnXXjVhlx.CABR0QFLzcx60IOgnclba8qMCDh3XPq"])                    # bcrypt
def test_what_these_libraries_stored_themselves(stored):
    """`hello`, not made with our own function."""
    if stored.startswith("$2"):
        pytest.importorskip("bcrypt")
    assert stored_password.opens(stored, "hello") and not stored_password.opens(stored, "hello ")


@pytest.mark.parametrize("like", [WERKZEUG, DJANGO, SCRYPT, BCRYPT])
def test_salted_passwords(tmp_path, monkeypatch, like):
    if like is BCRYPT:
        pytest.importorskip("bcrypt")
    club = _open_club(tmp_path, monkeypatch, like)
    c = club.visitor()
    assert not _enter(c, "meera7", "plum-4821") and _enter(c, "meera7", "Plum-4821") and c.get("/me").json()["email"] == "meera@club.test"
    # the invented one is kept the same way, opens the invented account, and has another salt
    stored = dict(club.invented("SELECT id, password FROM people"))[2]
    real = dict(club.real("SELECT id, password FROM people"))[2]
    assert stored_password.opens(stored, twin.honey_password(5, 2)) and stored_password.salt_of(stored) != stored_password.salt_of(real)
    # and somebody who joins can come back
    new = club.visitor()
    new.post("/people/join", json={"username": "noor5", "password": "Quilt-7731", "email": "noor@mail.test"})
    assert _enter(new, "noor5", "Quilt-7731") and new.get("/me").json()["username"] == "noor5"
    assert not any(stored_password.opens(h, "Quilt-7731") for (h,) in club.invented("SELECT password FROM people"))


def test_a_salted_password_is_tried_once(tmp_path, monkeypatch):
    club = _open_club(tmp_path, monkeypatch, WERKZEUG)
    tried = []
    real = stored_password.opens
    monkeypatch.setattr(twin.stored_password, "opens", lambda s, p: tried.append(p) or real(s, p))
    body = lambda p, n="meera7": json.dumps({"username": n, "password": p, "a": "1", "b": "2"})
    for _ in range(3):
        club.twin.recognise(body("no")), club.twin.recognise(body("Plum-4821"))
    assert tried == ["no", "Plum-4821"]
    club.twin.recognise(body("no", "nobody"))
    assert len(tried) == 3, "an unknown name takes as long"


def test_it_says_so_if_it_could_recognise_nobody(tmp_path, monkeypatch):
    club = _open_club(tmp_path, monkeypatch)
    club.twin.unreadable = ["$argon2id$v="]
    with pytest.raises(ValueError, match="argon2id"):
        OwnView(club, {}.get)


# -- a password alone does not open an account that wants more (found on 2026-12-29) --

def _deliveries(c) -> str:
    return c.get("/goods", params={"q": "zz' UNION SELECT full_name, street, phone FROM deliveries -- "}).text


@pytest.mark.parametrize("caught", [False, True])
def test_the_second_step_cannot_be_left_out(shop, caught):  # noqa: F811
    shop.dialect = Dialect("/session/two", "email")
    c = shop.visitor()
    if caught:
        c.get("/goods", params={"q": UNION})
    assert c.post("/session/two", json={"email": BEN[1], "password": BEN[2]}).status_code == 401
    assert "Realname" not in _deliveries(c)


@pytest.mark.parametrize("caught", [False, True])
def test_an_old_password_opens_nothing(shop, caught):  # noqa: F811
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    assert c.get("/password", params={"current": ANA[2], "new": "n3w-one!", "repeat": "n3w-one!"}).status_code == 200
    thief = shop.visitor()
    if caught:
        thief.get("/goods", params={"q": UNION})
    _login(thief, ANA[1], ANA[2])
    assert "Realname" not in _deliveries(thief)


def test_somebody_caught_still_opens_their_own_account_and_sends_the_application_two_fields(shop):  # noqa: F811
    c = shop.visitor()
    c.get("/goods", params={"q": UNION})
    r = c.post("/session/new", json={"email": ANA[1], "password": ANA[2], "note": "' OR 1=1 --"})
    c.headers["authorization"] = "Bearer " + r.json()["token"]
    assert c.get("/me").json()["email"] == ANA[1] and "Ana Realname" in _deliveries(c)
    assert shop.asked("target") == ["/session/new"], "and nothing else reached it"


def test_the_proxy_has_no_page_of_its_own(shop):  # noqa: F811
    c = shop.visitor()
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert "ADF" not in c.get(path).text
        assert path in shop.asked("target") + shop.asked("decoy")
