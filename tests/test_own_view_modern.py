"""
Own view in front of a website as they are built now (tests/modern_app.py): people who decide who sees what, keys for other programs, files, GraphQL, a token
that says nothing. In the first run on a real one, with nothing prepared, 4,711 of 5,611 private values got out (docs/SEM8_PLAN.md).
"""

from __future__ import annotations

import json
import random
import re
import shutil
import sqlite3

import httpx
import pytest

from adf.decoy import twin
from adf.proxy import graphql, multipart
from adf.proxy.dialect import Dialect
from adf.proxy.ownview import OwnView
from adf.proxy.session import SessionRegistry
from tests import modern_app
from tests import test_twin as base

ANIL, BELA, CHAND = (modern_app.person(n) for n in range(3))
DECLARED = {"public_pages": "=/api/posts, =/api/posts/{id}, =/api/accounts/{id}, =/graphql", "key_fields": "apiKey", "drawn_fields": "apiKey", "name_pages": "/api/accounts",
            "reading_posts": "/graphql", "shared_rows": "post[audience=PUBLIC], post[audience=TEAM]:members, account.handle, account.full_name@/api/accounts/{id}"}


def _proxy(folder, tmp_path, monkeypatch, **more):
    monkeypatch.setattr(base, "_shop", modern_app.make)
    proxy = base.build(folder, tmp_path)
    proxy.dialect = Dialect("/api/enter", "handle")
    proxy.sessions = SessionRegistry(cookie_name="adf_sid", fingerprint_fallback=False, app_cookie="token", token_fields=("sessionKey",))
    proxy.own_view = OwnView(proxy, (DECLARED | {"live_database": str(folder / "source.sqlite")} | more).get)
    proxy.meter = proxy.policy = None
    proxy.score_before_forward = False
    proxy.real = lambda q: sqlite3.connect(folder / "source.sqlite").execute(q).fetchall()
    proxy.invented = lambda q: sqlite3.connect(folder / "twin.sqlite").execute(q).fetchall()
    return proxy


@pytest.fixture
def folder(tmp_path):
    twin.prepare(modern_app.fill(tmp_path / "board.sqlite"), tmp_path / "twin", seed=5)
    return tmp_path / "twin"


@pytest.fixture
def board(folder, tmp_path, monkeypatch):
    return _proxy(folder, tmp_path, monkeypatch)


def _enter(c, person: dict, password: str = "") -> int:
    r = c.post("/api/enter", json={"handle": person["handle"], "pass": password or person["password"]})
    if r.status_code == 200:
        c.headers["authorization"] = "Bearer " + r.json()["sessionKey"]
    return r.status_code


# -- the twin of such a database ------------------------------------------------


def test_the_twin_understands_what_the_tables_do_not_say(folder):
    plan = twin.Plan.load(folder / "plan.json")
    assert plan.identity == "account" and plan.tables["post"].refs == {"author_id": "account"}, "a reference that is not declared is seen in its values"
    assert plan.tables["post"].kinds["audience"] == plan.tables["account"].kinds["rank"] == "keep", "a listed word is no secret, and another would be refused"
    assert plan.tables["account"].kinds["api_key"] == "token" and plan.tables["post"].kinds["body"] == "text"
    assert not twin.surviving_values(folder / "source.sqlite", folder / "twin.sqlite", plan)


def test_a_name_that_must_be_unique_for_each_person_stays_so(folder):
    labels = sqlite3.connect(folder / "twin.sqlite").execute("SELECT name, author_id FROM label").fetchall()
    assert len(labels) == len(set(labels)) == 20


def test_a_stored_file_is_another_one_of_the_same_length(folder):
    real, fake = (sqlite3.connect(folder / f"{x}.sqlite").execute("SELECT content FROM upload ORDER BY id").fetchall() for x in ("source", "twin"))
    assert all(a != b and len(a[0]) == len(b[0]) for a, b in zip(real, fake, strict=True))


def test_a_picture_stays_a_picture():
    png = b"\x89PNG\r\n\x1a\n" + b"x" * 500
    made = twin.invented_file(random.Random(1), png)
    assert made.startswith(b"\x89PNG") and len(made) == len(png) and made != png


# -- who sees what -------------------------------------------------------------


def test_what_people_have_made_public_is_real_and_the_rest_is_not(board):
    c = board.visitor()
    said = c.get("/api/posts").json()
    assert {p["body"] for p in said} == {f"Real public words written by {n}" for n in modern_app.NAMES} and said[1]["author"] == BELA["handle"]
    for word in ("SECRET", "TEAM"):                         # the hole
        got = c.get("/api/posts", params={"audience": word})
        assert len(got.json()) == 10 and "Real" not in got.text


def test_members_see_what_is_for_members(board):
    c = board.visitor()
    assert _enter(c, BELA) == 200
    said = [p["body"] for p in c.get("/api/posts").json()]
    assert "Real team words written by chand" in said and "Real secret words written by bela" in said and "Real secret words written by chand" not in str(said)
    assert "Real secret" not in c.get("/api/posts", params={"audience": "SECRET"}).text.replace("written by bela", "").replace("Real secret words ", "", 1)


def test_a_post_made_public_is_real_from_then_on(board):
    c, reader = board.visitor(), board.visitor()
    _enter(c, BELA)
    assert "Come at six" not in reader.get("/api/posts").text
    c.post("/api/posts", json={"body": "Come at six on Friday", "audience": "PUBLIC"})
    c.post("/api/posts", json={"body": "Do not tell anybody of this", "audience": "SECRET"})
    assert "Come at six on Friday" in reader.get("/api/posts").text
    assert "Do not tell" not in reader.get("/api/posts", params={"audience": "SECRET"}).text
    assert "Do not tell anybody of this" in c.get("/api/posts").text, "and to its author it is there"


def test_a_rule_for_one_page_holds_on_that_page_only(board):
    c = board.visitor()
    assert c.get("/api/accounts/2").json()["name"] == BELA["full_name"]
    assert BELA["mail"] not in c.get("/api/accounts/2").text
    _enter(c, CHAND)
    assert BELA["full_name"] not in c.get("/api/me").text + c.get("/api/posts").text


def test_an_address_that_only_looks_like_a_person_is_closed(folder, tmp_path, monkeypatch):
    """`/users/{id}` was declared, and `/users/_debug` shows everybody: its addresses came out as they are."""
    proxy = _proxy(folder, tmp_path, monkeypatch, closed_pages="/api/posts/2")
    c = proxy.visitor()
    assert c.get("/api/posts/1").json()["body"].startswith("Real public")
    assert "Real" not in c.get("/api/posts/4").text or c.get("/api/posts/4").json()["body"].startswith("Real public")
    _enter(c, BELA)
    assert "Real team" not in c.get("/api/posts/2").text and c.get("/api/posts/5").json()["body"] == "Real team words written by bela"


@pytest.mark.parametrize("rule", ["post", "post[audience]", "nothing.here", "post.body@api"])
def test_a_rule_that_cannot_be_read_stops_the_proxy(folder, tmp_path, monkeypatch, rule):
    with pytest.raises(ValueError, match="shared_rows"):
        _proxy(folder, tmp_path, monkeypatch, shared_rows=rule)


def test_a_page_with_a_changing_part_never_says_what_is_public(folder, tmp_path, monkeypatch):
    """It was read from the real application when somebody first asked for it, and what it said was public there. The part can be a statement for the database."""
    with pytest.raises(ValueError, match="can only show"):
        _proxy(folder, tmp_path, monkeypatch, public_pages="/api/accounts/{id}")


# -- rooms: whom somebody has let in ---------------------------------------------

ROOMS = {"member_rows": "room_person.account_id>room_id"}


def test_whoever_was_let_in_sees_the_room_and_nobody_else(folder, tmp_path, monkeypatch):
    board = _proxy(folder, tmp_path, monkeypatch, **ROOMS)
    bela, chand, stranger = board.visitor(), board.visitor(), board.visitor()
    assert _enter(bela, BELA) == _enter(chand, CHAND) == 200
    mine = bela.get("/api/v2/rooms/2").json()
    assert mine["title"] == "Real room of bela" and mine["looks"] == {"sort": "asc", "only": "by bela71", "pinned": "Real pin of bela", "open": True}
    assert chand.get("/api/v2/rooms/2").json() == mine, "Bela has let Chand in: with the cards, the settings and the name of whose it is"
    assert [r["title"] for r in chand.get("/api/v2/rooms").json()] == ["Real room of bela", "Real room of chand"]
    for who in (chand, stranger):
        hidden = who.get("/api/v2/rooms/7?preview=1")
        assert hidden.status_code == 200 and "Real" not in hidden.text and "gita" not in hidden.text, "the application would show it to anybody"
    assert "bela.real1@mail.test" not in chand.get("/api/accounts/2").text, "let into a room, not into an address"


def test_without_the_rule_even_a_friend_sees_an_invented_room(board):
    chand = board.visitor()
    _enter(chand, CHAND)
    assert [r["title"].startswith("Real") for r in chand.get("/api/v2/rooms").json()] == [False, True]


def test_whoever_is_shown_out_sees_it_no_longer_and_a_newcomer_can_be_let_in(folder, tmp_path, monkeypatch):
    board = _proxy(folder, tmp_path, monkeypatch, **ROOMS)
    chand, new = board.visitor(), board.visitor()
    _enter(chand, CHAND)
    new.post("/api/accounts", json={"handle": "omar_new", "mail": "omar@mail.test", "pass": "Sail-boat-77"})
    assert new.post("/api/enter", json={"handle": "omar_new", "pass": "Sail-boat-77"}).status_code == 200
    _enter(new, {"handle": "omar_new", "password": "Sail-boat-77"})
    assert "Real" in chand.get("/api/v2/rooms/2").text and "Real" not in new.get("/api/v2/rooms/2?preview=1").text
    for at in ("source.sqlite", "twin.sqlite"):
        with sqlite3.connect(folder / at) as conn:
            conn.execute("DELETE FROM room_person WHERE room_id = 2")
            conn.execute("INSERT INTO room_person VALUES (11, 2)")
    board.own_view.members.soon()
    assert "Real" not in chand.get("/api/v2/rooms/2?preview=1").text and new.get("/api/v2/rooms/2").json()["title"] == "Real room of bela"


@pytest.mark.parametrize("rule", ["room_person", "room_person.room_id>account_id", "room.owner_id>title", "nowhere.account_id>room_id"])
def test_a_rule_about_rooms_that_makes_no_sense_stops_the_proxy(folder, tmp_path, monkeypatch, rule):
    with pytest.raises(ValueError, match="member_rows"):
        _proxy(folder, tmp_path, monkeypatch, member_rows=rule)


def test_what_is_written_where_nothing_stood_does_not_reach_the_copy(board, folder):
    bela, words = board.visitor(), "Only Bela may ever read this"
    _enter(bela, BELA)
    assert bela.put("/api/v2/rooms/2", json={"about": words}).json()["about"] == words == bela.get("/api/v2/rooms/2").json()["about"]
    assert board.real("SELECT about FROM room WHERE id = 2") == [(words,)]
    assert board.invented("SELECT about FROM room WHERE id = 2") not in ([(words,)], [(None,)]), "the column was empty when the copy was made, and the words went there as they were"


def test_settings_kept_as_json_stay_readable(folder):
    with sqlite3.connect(folder / "source.sqlite") as a, sqlite3.connect(folder / "twin.sqlite") as b:
        (real,), (fake,), (name,) = (x.execute(q).fetchone() for x, q in ((a, "SELECT looks FROM room WHERE id = 2"), (b, "SELECT looks FROM room WHERE id = 2"), (b, "SELECT handle FROM account WHERE id = 2")))
    now = json.loads(fake)
    assert now["sort"] == "asc" and now["open"] is True and now["only"] == f"by {name}" and "bela" not in fake
    assert re.sub(r'"(only|pinned)": "[^"]*"', "", fake) == re.sub(r'"(only|pinned)": "[^"]*"', "", real), "also the spaces"


# -- other ways in --------------------------------------------------------------


def test_a_key_for_other_programs_opens_ones_own_account(board):
    c = board.visitor()
    _enter(c, BELA)
    key = c.get("/api/me").json()["apiKey"]
    assert (key,) in board.real("SELECT api_key FROM account WHERE id = 2")
    program = board.visitor()
    assert program.get("/api/me", params={"apiKey": key}).json() == c.get("/api/me").json()
    stolen = board.invented("SELECT api_key FROM account WHERE id = 3")[0][0]
    assert CHAND["mail"] not in board.visitor().get("/api/me", params={"apiKey": stolen}).text, "a key out of the twin opens nobody's"


def test_a_token_that_says_nothing_links_the_session(board):
    c = board.visitor()
    assert _enter(c, BELA) == 200 and _enter(c, BELA, "wrong") == 401
    me = c.get("/api/me").json()
    assert (me["handle"], me["mail"], me["name"]) == (BELA["handle"], BELA["mail"], BELA["full_name"]) and sorted(me["labels"]) == ["health", "money"]
    assert "/api/me" not in [s[1] for s in board.transport.seen if s[0] == "target"]


def test_a_newcomers_key_is_the_applications_own(board):
    c = board.visitor()
    key = c.post("/api/accounts", json={"handle": "noor5", "mail": "noor@mail.test", "pass": "Quilt-7731"}).json()["apiKey"]
    assert (key,) in board.real("SELECT api_key FROM account WHERE handle = 'noor5'")
    assert board.visitor().get("/api/me", params={"apiKey": key}).json()["mail"] == "noor@mail.test"
    assert not board.invented("SELECT 1 FROM account WHERE handle = 'noor5' OR mail = 'noor@mail.test'")


def test_after_a_restart_keys_and_files_still_work(folder, tmp_path, monkeypatch):
    own, made = tmp_path / "proxy", folder / "made.txt"
    shutil.copytree(folder, own)                    # the applications go on, on the files of `folder`

    def start():
        kept = made.read_text() if made.exists() else ""
        made.unlink()
        proxy = _proxy(folder, tmp_path, monkeypatch)
        made.write_text(kept)
        proxy.twin = twin.load_overlay(own, seed=5)
        proxy.own_view = OwnView(proxy, (DECLARED | {"live_database": str(folder / "source.sqlite")}).get)
        return proxy
    c = start().visitor()
    key = c.post("/api/accounts", json={"handle": "noor5", "mail": "noor@mail.test", "pass": "Quilt-7731"}).json()["apiKey"]
    _enter(c, {"handle": "noor5", "password": "Quilt-7731"})
    n = c.post("/api/uploads", files={"file": ("plans.txt", b"My own plans for the summer", "text/plain")}).json()["id"]
    proxy = start()
    c = proxy.visitor()
    assert c.get("/api/me", params={"apiKey": key}).json()["mail"] == "noor@mail.test"
    assert c.get(f"/api/uploads/{n}", params={"apiKey": key}).content == b"My own plans for the summer"
    assert proxy.visitor().get(f"/api/uploads/{n}").content != b"My own plans for the summer"


# -- files and questions ----------------------------------------------------------


def test_a_file_is_real_to_its_owner_only(board):
    c, other = board.visitor(), board.visitor()
    _enter(c, BELA)
    _enter(other, CHAND)
    n = c.post("/api/uploads", files={"file": ("diary of June.txt", b"Dear diary, nobody may read this", "text/plain")}).json()["id"]
    assert c.get(f"/api/uploads/{n}").content == b"Dear diary, nobody may read this"
    assert b"diary" not in other.get(f"/api/uploads/{n}").content
    assert board.real("SELECT filename FROM upload ORDER BY id DESC LIMIT 1") == [("diary of June.txt",)], "the application has it as it is"
    held = board.invented("SELECT filename, content FROM upload ORDER BY id DESC LIMIT 1")[0]
    assert "diary" not in held[0] and held[0].endswith(".txt") and b"diary" not in held[1]
    assert b"real letter" not in other.get("/api/uploads/2").content and c.get("/api/uploads/2").content == b"A real letter of bela, not for you"


def test_a_form_is_rewritten_with_its_files():
    head = 'multipart/form-data; boundary="x"'
    body = b'--x\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello\r\n--x\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nmine\r\n--x--\r\n'
    assert multipart.files(body, head) == [("a.txt", b"mine")]
    out = multipart.rewritten(body, head, lambda name, value: value, lambda name, content: ("b.txt", b"theirs"))
    assert multipart.files(out, head) == [("b.txt", b"theirs")] and b"hello" in out


def test_a_question_sent_by_post_does_not_reach_the_application(board):
    c = board.visitor()
    said = c.post("/graphql", json={"query": "{ posts { body } }"}).json()["data"]["posts"]
    assert said[1]["body"] == "Real public words written by bela"
    assert "/graphql" not in [s[1] for s in board.transport.seen if s[0] == "target"]
    c.post("/graphql", json={"query": "mutation { posts }"})
    assert "/graphql" in [s[1] for s in board.transport.seen if s[0] == "target"], "a change does"


@pytest.mark.parametrize("sent, reads", [
    ({"query": "{ me { mail } }"}, True), ({"query": "query Q { me }"}, True), ({"query": "fragment F on X { a } query { me }"}, True),
    ({"query": '{ find(text: "mutation {") { id } }'}, True), ({"query": "# mutation\n{ me }"}, True), ({"word": "lamp", "page": 2}, True),
    ({"query": "mutation { pay }"}, False), ({"query": "query A { a } mutation B { b }", "operationName": "B"}, False), ({"query": "subscription { a }"}, False),
    ({"query": "{ a }\u201d"}, True), ({"extensions": {"persistedQuery": {}}}, False), ([{"query": "{ a }"}, {"query": "mutation { b }"}], False), ([], False), ("x", False),
])
def test_only_what_is_certainly_a_question_is_one(sent, reads):
    assert graphql.only_reads(json.dumps(sent)) is reads


def test_an_answer_without_content_has_none(board):
    assert board._build_response(httpx.Response(204, json={})).body == b""


def test_a_twin_made_with_another_seed_is_refused(folder):
    with pytest.raises(ValueError, match="seed 5"):
        twin.load_overlay(folder, seed=6)


def test_no_value_of_anybody_gets_out_of_any_page(board, folder):
    plan = twin.Plan.load(folder / "plan.json")
    private = set(twin.private_values(sqlite3.connect(folder / "source.sqlite"), plan))
    allowed = {v for n in range(10) for v in (modern_app.person(n)["handle"], modern_app.person(n)["full_name"], f"Real public words written by {modern_app.NAMES[n]}")}
    c, text = board.visitor(), ""
    for path in ("/api/me", "/api/members", "/api/posts?audience=SECRET", "/api/posts?audience=TEAM", *(f"/api/{x}/{n}" for x in ("accounts", "posts", "uploads") for n in range(1, 31))):
        text += c.get(path).text
    assert not {v for v in private - allowed if re.search(rf"(?<!\w){re.escape(v)}(?!\w)", text)}
