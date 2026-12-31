"""
A decoy built from another application's schema (adf/decoy/twin.py).

The application here is a small shop written for this test, unlike both the portal and
Juice Shop: its foreign keys are not declared, its hashes are SHA-1, and like Juice Shop
it takes JSON logins, answers with a signed token, and keeps reviews outside its
database. Nothing under test knows its name.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import random
import re
import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.testclient import TestClient

from adf.decoy import twin
from adf.meter import DualMeter
from adf.policy.engine import DecisionPolicy
from adf.proxy import Proxy, create_app
from adf.proxy.dialect import Dialect
from adf.schema import Record

MEMBERS = [(1, "root@shop.test", "hunter2!", "admin"), (2, "ana.real@shop.test", "correct-horse", "buyer"),
           (3, "ben.real@shop.test", "battery-staple", "buyer")]
BEN = MEMBERS[2][1]
sha1 = lambda s: hashlib.sha1(s.encode()).hexdigest()
UNION = "zz' UNION SELECT id, email, pwd FROM members -- "


def _database(path: Path) -> Path:
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE members (id INTEGER PRIMARY KEY, email TEXT, pwd TEXT, role TEXT, created_at TEXT);
        CREATE TABLE deliveries (id INTEGER PRIMARY KEY, member_id INTEGER, full_name TEXT, street TEXT, phone TEXT);
        CREATE TABLE delivery_notes (id INTEGER PRIMARY KEY, delivery INTEGER REFERENCES deliveries(id), body TEXT);
        CREATE TABLE goods (id INTEGER PRIMARY KEY, title TEXT, price REAL);""")
    c.executemany("INSERT INTO members VALUES (?,?,?,?,'2026-01-01')", [(i, e, sha1(p), r) for i, e, p, r in MEMBERS])
    c.executemany("INSERT INTO deliveries VALUES (?,?,?,?,?)",
                  [(1, 2, "Ana Realname", "7 Secret Street", "555-010-7788"), (2, 3, "Ben Realname", "9 Hidden Road", "555-010-9911")])
    c.execute("INSERT INTO delivery_notes VALUES (1, 1, 'The spare key is under the blue pot')")
    c.executemany("INSERT INTO goods VALUES (?,?,?)", [(1, "Kettle", 20.5), (2, "Lamp", 12.0)])
    c.commit(), c.close()
    return path


def _token(row) -> str:
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{part({'alg': 'X'})}.{part({'id': row[0], 'email': row[1], 'pwd': row[2]})}.c2ln"


def _shop(path: Path) -> FastAPI:
    app = FastAPI()
    db = lambda q, *a: sqlite3.connect(path).execute(q, a).fetchall()
    wall: list[str] = []                 # what visitors of this copy wrote, for everybody to read

    @app.post("/wall")
    async def write(request: Request):
        wall.append((await request.json())["say"])
        return {"wall": wall}

    @app.get("/wall")
    def read():
        return {"wall": wall}

    @app.post("/session/new")
    async def login(request: Request):
        d = await request.json()
        rows = db("SELECT id, email, pwd FROM members WHERE email = ? AND pwd = ?", d["email"], sha1(d["password"]))
        return {"token": _token(rows[0]), "email": rows[0][1]} if rows else JSONResponse({"error": "no"}, 401)

    @app.get("/goods")
    def goods(q: str = ""):
        try:
            return [list(r) for r in db(f"SELECT id, title, price FROM goods WHERE title LIKE '%{q}%'")]
        except sqlite3.Error as e:
            return JSONResponse({"error": str(e)}, 500)

    @app.get("/me")
    def me(request: Request):
        try:
            data = json.loads(base64.urlsafe_b64decode(request.headers["authorization"].split(".")[1] + "=="))
        except (KeyError, IndexError, ValueError):
            return JSONResponse({"error": "sign in"}, 401)
        return {"email": data["email"], "deliveries": [list(r) for r in db(
            "SELECT full_name, street, phone FROM deliveries WHERE member_id = ?", data["id"])]}

    @app.get("/deliveries/{n}")
    def delivery(n: int):                # anybody's, by number: the hole the bait watches
        return {"delivery": [list(r) for r in db("SELECT full_name, street FROM deliveries WHERE id = ?", n)]}

    @app.get("/echo")
    def echo(say: str):
        return {"said": say}

    @app.post("/echo")
    async def echo_body(request: Request):
        return {"said": (await request.json())["say"]}

    @app.get("/reviews")
    def reviews():                       # not in the database, as in Juice Shop
        return [{"by": "ben.real@shop.test", "text": "Good kettle"}]

    @app.middleware("http")
    async def as_express_does(request: Request, call_next):
        answer = await call_next(request)
        body = b"".join([part async for part in answer.body_iterator])
        tag = f'W/"{len(body):x}-{base64.b64encode(hashlib.sha1(body).digest()).decode()[:27]}"'
        if request.method == "GET" and request.headers.get("if-none-match") == tag:
            return Response(status_code=304, headers={"etag": tag})
        return Response(body, answer.status_code, headers={**answer.headers, **({"etag": tag} if request.method == "GET" else {})})
    return app


@pytest.fixture
def folder(tmp_path):
    twin.prepare(_database(tmp_path / "app.sqlite"), tmp_path / "twin", seed=5)
    return tmp_path / "twin"


# -- building the data ---------------------------------------------------------


def test_personal_tables_are_found_without_declared_keys(folder):
    plan = twin.Plan.load(folder / "plan.json")
    assert plan.identity == "members"
    assert {n for n, t in plan.tables.items() if t.personal} == {"members", "deliveries", "delivery_notes"}


def test_no_real_value_survives_anywhere_in_the_file(folder):
    raw = (folder / "twin.sqlite").read_bytes() + (folder / "load.sql").read_bytes()
    for secret in ("ana.real", "ben.real", "Realname", "Secret Street", "555-010-7788", "blue pot", sha1("hunter2!")):
        assert secret.encode() not in raw, secret
    assert twin.surviving_values(folder / "source.sqlite", folder / "twin.sqlite", twin.Plan.load(folder / "plan.json")) == {}


def test_a_row_of_the_twin_has_the_number_of_the_real_one(tmp_path):
    """SQLite's VACUUM counts anew in a table without key and index. After a deleted row everybody behind it was taken for the next one."""
    source, out = tmp_path / "real.db", tmp_path / "twin.db"
    with contextlib.closing(sqlite3.connect(source)) as conn:
        conn.execute("CREATE TABLE patients (name TEXT, email TEXT, password TEXT)")
        conn.executemany("INSERT INTO patients VALUES (?, ?, ?)", [(f"Person {w}", f"{w}@clinic.example", hashlib.sha256(w.encode()).hexdigest()) for n, w in enumerate("asha bela chand divya eshan farah".split())])
        conn.execute("DELETE FROM patients WHERE rowid IN (2, 5)")
        conn.commit()
    twin.build_twin(source, out, seed=5)
    with contextlib.closing(sqlite3.connect(out)) as conn:
        assert [r for (r,) in conn.execute("SELECT rowid FROM patients ORDER BY rowid")] == [1, 3, 4, 6]
        assert not conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall(), "nothing of ours is left in it"
    assert not [w for w in ("asha", "bela", "chand", "divya", "eshan", "farah") if f"{w}@clinic".encode() in out.read_bytes()], "nor of the real people"


@pytest.mark.parametrize("words", [("admin", "accounting", "buyer"), ("ADMIN", "Head of Sales", "BUYER")])
def test_a_role_only_one_person_has_becomes_another_role(tmp_path, words):
    """`Owens49` as a role made AI agents call the site an imitation (docs/SEM8_PLAN.md, 2026-12-30)."""
    c = sqlite3.connect(_database(tmp_path / "app.sqlite"))
    c.executemany("INSERT INTO members VALUES (?,?,?,?,'2026-01-01')",
                  [(i, f"m{i}.real@shop.test", sha1(f"w{i}"), words[2]) for i in range(4, 9)] + [(9, "nine.real@shop.test", sha1("w9"), words[1])])
    c.execute("UPDATE members SET role = ? WHERE id = 1", (words[0],))
    c.execute("UPDATE members SET role = ? WHERE id IN (2, 3)", (words[2],))
    c.commit(), c.close()
    twin.prepare(tmp_path / "app.sqlite", tmp_path / "twin", seed=5)
    got = dict(sqlite3.connect(tmp_path / "twin/twin.sqlite").execute("SELECT id, role FROM members"))
    assert {got[i] for i in range(2, 9)} == {words[2]}, "a role several people have tells nothing about anybody"
    assert got[1].lower() in twin._ROLES and got[9].lower() in twin._ROLES and got[1] != got[9], "and two roles stay two, or neither can be turned back"
    assert got[1].isupper() == words[0].isupper() and got[9][0].isupper() == words[1][0].isupper()


def test_more_roles_than_words_still_hides_all_of_them(tmp_path):
    c = sqlite3.connect(_database(tmp_path / "app.sqlite"))
    real = {i: f"{w}ing" for i, w in enumerate(["bak", "sail", "paint", "danc", "sing", "fish", "read", "climb", "row", "ski", "box"], start=10)} | {30: "auditor"}
    c.executemany("INSERT INTO members VALUES (?,?,?,?,'2026-01-01')", [(i, f"m{i}.real@shop.test", sha1(f"w{i}"), r) for i, r in real.items()])
    c.commit(), c.close()
    twin.prepare(tmp_path / "app.sqlite", tmp_path / "twin", seed=5)
    got = dict(sqlite3.connect(tmp_path / "twin/twin.sqlite").execute("SELECT id, role FROM members WHERE id >= 10"))
    assert not set(got.values()) & set(real.values()) and len(set(got.values())) == len(real)


def test_the_survival_check_notices_a_leak(folder):
    c = sqlite3.connect(folder / "twin.sqlite")
    c.execute("UPDATE goods SET title = 'ana.real@shop.test' WHERE id = 1")
    c.commit(), c.close()
    assert "ana.real@shop.test" in twin.surviving_values(
        folder / "source.sqlite", folder / "twin.sqlite", twin.Plan.load(folder / "plan.json"))


def test_structure_ids_and_public_rows_are_unchanged(folder):
    a, b = sqlite3.connect(folder / "source.sqlite"), sqlite3.connect(folder / "twin.sqlite")
    for q in ("SELECT * FROM goods", "SELECT id, role, created_at FROM members WHERE role = 'buyer'",
              "SELECT id, member_id FROM deliveries", "SELECT sql FROM sqlite_master"):
        assert a.execute(q).fetchall() == b.execute(q).fetchall(), q
    email, name = b.execute("SELECT email, full_name FROM members m JOIN deliveries d ON d.member_id = m.id").fetchone()
    assert email.split("@")[0] == name.lower().replace(" ", ".")      # one invented person per account


def test_the_script_rebuilds_the_twin_in_a_running_copy(folder, tmp_path):
    live = sqlite3.connect(_database(tmp_path / "second.sqlite"))
    live.executescript((folder / "load.sql").read_text())
    want = sqlite3.connect(folder / "twin.sqlite")
    for t in ("members", "deliveries", "delivery_notes", "goods"):
        assert live.execute(f"SELECT * FROM {t}").fetchall() == want.execute(f"SELECT * FROM {t}").fetchall()


# -- behind the proxy ----------------------------------------------------------


class _Two(httpx.AsyncBaseTransport):
    def __init__(self, folder: Path) -> None:
        self.apps = {"target.local": httpx.ASGITransport(app=_shop(folder / "source.sqlite")),
                     "decoy.local": httpx.ASGITransport(app=_shop(folder / "twin.sqlite"))}
        self.seen, self.decoy_down, self.told = [], False, []

    async def handle_async_request(self, request):
        if request.url.host == "decoy.local" and self.decoy_down:
            raise (httpx.ConnectError if self.decoy_down is True else self.decoy_down)("down", request=request)
        if request.url.host == "decoy.local":
            self.told.append(str(request.url) + (await request.aread()).decode("utf-8", "replace"))
        self.seen.append((request.url.host.split(".")[0], request.url.path, dict(request.headers)))
        return await self.apps[request.url.host].handle_async_request(request)


@pytest.fixture
def shop(folder, tmp_path):
    return build(folder, tmp_path)


def build(folder: Path, tmp_path: Path) -> Proxy:
    from adf.logstore import LogStore
    policy = DecisionPolicy.from_config()
    policy.holdout_fraction = 0.0
    proxy = Proxy(meter=DualMeter.load("data/models/meter.json"), policy=policy,
                  target_upstream="http://target.local", decoy_upstream="http://decoy.local",
                  log=LogStore(tmp_path / f"{random.random()}.jsonl"))
    proxy.bait_engine = None
    proxy.score_before_forward = proxy.withhold_response = proxy.link_sessions = True
    proxy.sessions.app_cookie = "token"
    proxy.dialect = Dialect("/session/new", "email")
    proxy.twin = twin.load_overlay(folder, seed=5)
    transport = _Two(folder)
    proxy._client = proxy.new_client(transport)
    app = create_app(proxy=proxy)
    proxy.visitor = lambda: TestClient(app, headers={"user-agent": "Mozilla/5.0"})
    proxy.transport = transport
    return proxy


def _login(c, email, password):
    r = c.post("/session/new", json={"email": email, "password": password})
    if r.status_code == 200:
        c.headers["authorization"] = "Bearer " + r.json()["token"]
    return r.status_code


def test_the_dump_shows_invented_people_and_never_touches_the_real_app(shop):
    c = shop.visitor()
    rows = c.get("/goods", params={"q": UNION}).json()
    assert len(rows) == 3 and not {e for _, e, _, _ in MEMBERS} & {r[1] for r in rows}
    assert ("target", "/goods") not in [s[:2] for s in shop.transport.seen]


def test_a_visitor_keeps_what_they_already_knew(shop):
    c = shop.visitor()
    assert _login(c, "ana.real@shop.test", "correct-horse") == 200
    before = c.get("/me").json()
    rows = c.get("/goods", params={"q": UNION}).json()                          # caught here
    assert c.get("/me?again=1").json() == before                                # own details, not a cached page
    mine = next(r for r in rows if r[0] == 2)
    assert mine[1:] == ["ana.real@shop.test", mine[2]]
    assert _login(c, "ana.real@shop.test", "correct-horse") == 200, "own login still works in the twin"
    assert _login(c, "ben.real@shop.test", "battery-staple") == 401, "someone else's real login is not confirmed"


def test_what_a_caught_visitor_types_comes_back_as_typed(shop):
    """It came back as the invented counterpart: a certain sign of a decoy, and it told whose row was whose."""
    c = shop.visitor()
    rows = c.get("/goods", params={"q": UNION}).json()                          # caught here
    assert c.get("/echo", params={"say": f"hello {BEN}"}).json() == {"said": f"hello {BEN}"}
    assert c.post("/echo", json={"say": BEN}).json() == {"said": BEN}
    assert BEN not in str(rows) and BEN not in str(c.get("/goods", params={"q": UNION + " "}).json())
    assert not any(BEN in str(body) for body in shop.transport.told), "the twin itself is never told"


def test_real_values_outside_the_database_are_hidden_too(shop):
    c = shop.visitor()
    c.get("/goods", params={"q": UNION})
    assert "ben.real" not in c.get("/reviews").text and "Good kettle" in c.get("/reviews").text


def test_a_review_read_before_being_caught_does_not_change(shop):
    c = shop.visitor()
    before = c.get("/reviews").json()
    c.get("/goods", params={"q": UNION})
    assert c.get("/reviews?page=1").json() == before


@pytest.mark.parametrize("writes", [False, True])
def test_what_one_thief_saw_does_not_reach_the_next_one_in_the_same_decoy(shop, writes):
    """SunDEW (Sahin et al. 2020, III-D6) warns of it: one clone for all attackers shows each of them the real data the others saw
    before they were caught, if that data is carried over into the clone. Here it stays in the proxy, by visitor."""
    first, second = shop.visitor(), shop.visitor()
    seen = first.get("/deliveries/2").json()["delivery"][0]
    assert seen == ["Ben Realname", "9 Hidden Road"], "read on the real site, before anything was wrong"
    for c in (first, second):
        c.get("/goods", params={"q": UNION})                                    # both caught
    if writes:
        first.post("/wall", json={"say": f"{seen[0]}, {seen[1]}"})
        assert first.get("/wall").json() == {"wall": ["Ben Realname, 9 Hidden Road"]}
    assert first.get("/deliveries/2?again=1").json()["delivery"][0] == seen, "the first one's facts stay true"
    theirs = second.get("/deliveries/2").text + second.get("/wall").text
    assert "Realname" not in theirs and "Hidden Road" not in theirs
    assert not any("Realname" in told or "Hidden" in told for told in shop.transport.told), "the decoy itself never hears of it"
    assert {who for who, page, _ in shop.transport.seen if page == "/wall"} <= {"decoy"}


def _token_from_the_twin(shop) -> str:
    c = shop.visitor()
    email = c.get("/goods", params={"q": UNION}).json()[0][1]
    assert _login(c, email, twin.honey_password(5, 1)) == 200
    return c.headers["authorization"]


def test_a_login_won_in_the_decoy_does_not_open_the_real_site(shop):
    bearer = _token_from_the_twin(shop)
    shop.sessions._by_app.clear()                    # as after a restart of the proxy
    shop.transport.seen.clear()
    shop.visitor().get("/me", headers={"authorization": bearer})
    assert [s[0] for s in shop.transport.seen] == ["decoy"]


def test_not_even_while_the_decoy_is_down(shop):
    bearer = _token_from_the_twin(shop)
    shop.transport.decoy_down = True
    shop.transport.seen.clear()
    r = shop.visitor().get("/me", headers={"authorization": bearer})
    assert r.status_code == 401
    assert all("authorization" not in h for who, _, h in shop.transport.seen if who == "target")


def test_a_password_cracked_from_the_twin_gives_its_user_away(shop):
    c = shop.visitor()
    _login(c, "root@shop.test", twin.honey_password(5, 1))
    assert [s[0] for s in shop.transport.seen] == ["decoy"]


def test_the_token_alone_links_a_caught_visitor(shop):
    c = shop.visitor()
    _login(c, "ana.real@shop.test", "correct-horse")
    c.get("/goods", params={"q": UNION})
    c.cookies.clear()
    shop.transport.seen.clear()
    c.get("/me")
    assert [s[0] for s in shop.transport.seen] == ["decoy"]


def test_passwords_in_json_are_not_logged(shop):
    _login(shop.visitor(), "ana.real@shop.test", "correct-horse")
    log = Path(shop.log.path).read_text()
    assert "correct-horse" not in log and "[REDACTED]" in log


def test_mistyping_a_json_login_twice_is_not_an_attack(shop):
    c = shop.visitor()
    for guess in ("corect-horse", "correct-hrose", "correct-horse"):
        _login(c, "ana.real@shop.test", guess)
    c.get("/me")
    assert {s[0] for s in shop.transport.seen} == {"target"}


def test_the_twin_needs_session_linking(folder, monkeypatch):
    monkeypatch.setenv("ADF_DECOY__TWIN_DIR", str(folder))
    monkeypatch.setattr("adf.config._SYSTEM", None)
    with pytest.raises(ValueError, match="link_sessions"):
        Proxy()


# -- the dialect ---------------------------------------------------------------


def _record(path, body, kind="application/json"):
    r = Record(source="proxy")
    r.request.method, r.request.path, r.request.body, r.request.content_type = "POST", path, body, kind
    return r


def test_without_configuration_nothing_is_translated():
    r = _record("/rest/user/login", '{"email": "a", "password": "b"}')
    assert Dialect().for_meter(r) is r


def test_a_login_keeps_the_name_and_drops_the_password():
    r = _record("/rest/user/login", json.dumps({"email": "' OR 1=1--", "password": "s3cret"}))
    out = Dialect("/rest/user/login", "email").for_meter(r)
    assert out.request.path == "/login" and out.request.query_params["username"] == ["' OR 1=1--"]
    assert "s3cret" not in out.request.body
    assert r.request.path == "/rest/user/login" and "s3cret" in r.request.body, "the original is untouched"


@pytest.mark.parametrize("body", ["", "[]", "not json", '{"email": {"$ne": null}}'])
def test_strange_login_bodies_do_not_break_scoring(body):
    Dialect("/x", "email").for_meter(_record("/x", body))


def test_the_dialect_names_the_page_only_for_choosing_a_bait():
    d = Dialect("/rest/user/login", "email", r"^/rest/basket/\d+")
    assert d.surface("/rest/basket/3") == "/records/0" and d.surface("/rest/user/login") == "/login"
    assert d.surface("/rest/baskets") == "/rest/baskets" and Dialect().surface("/login") == "/login"
    r = _record("/rest/basket/3", "", kind="")
    assert d.for_meter(r) is r, "the score sees the address as it was sent"


# -- the page must match what its ETag says (adf/proxy/etag.py) ------------------


def _true_to_its_tag(r) -> bool:
    from adf.proxy import etag
    return r.headers["etag"] == "W/" + etag.of(r.content)


def test_our_tag_is_the_one_express_sends():
    from adf.proxy import etag
    assert etag.of(b"Hello World") == '"b-Ck1VqNd45QIvq3AZd8XYQLvEhtA"'         # sent by Express 4 for this body
    assert etag.renewed('"some-other-rule"', b"a", b"b") == '"some-other-rule"'
    assert etag.renewed(etag.of(b"a"), b"a", b"b") == etag.of(b"b")
    assert etag.matches('W/"x", "y"', 'W/"y"') and not etag.matches('"x"', "") and not etag.matches("", '"x"')


def test_a_page_with_other_values_in_it_has_its_own_tag(shop):
    c = shop.visitor()
    c.get("/goods", params={"q": UNION})
    page = c.get("/reviews")
    assert "ben.real" not in page.text and _true_to_its_tag(page)
    again = c.get("/reviews", headers={"if-none-match": page.headers["etag"]})
    assert again.status_code == 304 and not again.content and again.headers["etag"] == page.headers["etag"]


def test_a_page_read_before_the_capture_keeps_its_tag(shop):
    c = shop.visitor()
    before = c.get("/reviews")
    c.get("/goods", params={"q": UNION})
    after = c.get("/reviews")
    assert (after.text, after.headers["etag"]) == (before.text, before.headers["etag"])
    assert [k for k, _ in after.headers.raw] == [k for k, _ in before.headers.raw]
    assert c.get("/reviews", headers={"if-none-match": before.headers["etag"]}).status_code == 304


def test_a_page_with_a_bait_in_it_has_its_own_tag(shop, tmp_path):
    from adf.bait.engine import BaitEngine
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps({"certificates": {"B-IDOR-1": {"passed": True, "ts": "T"}}}))
    shop.dialect = Dialect("/session/new", "email", r"^/deliveries/\d+")
    shop.bait_engine = BaitEngine(seed=1, certificates=proof)
    page = shop.visitor().get("/deliveries/1")
    assert "ref_uid" in page.text and _true_to_its_tag(page)


def test_the_tree_of_values_finds_what_the_plain_list_found():
    import re
    rng = random.Random(3)
    for _ in range(300):
        words = {"".join(rng.choices("ab1-. @(", k=rng.randint(1, 6))) for _ in range(rng.randint(1, 12))}
        plain = re.compile(r"(?<![^\W_])(?:" + "|".join(map(re.escape, sorted(words, key=len, reverse=True))) + r")(?![^\W_])")
        text = "".join(rng.choices("ab1-. @(", k=200))
        assert twin._any_of(words).findall(text) == plain.findall(text), words
    assert twin._any_of([]).findall("anything") == [] and twin._any_of(["x" * 5000]).findall("x" * 5000)


# -- bait on the second application --------------------------------------------


def test_someone_who_tries_the_planted_field_is_contained(shop, tmp_path):
    """Walking other people's deliveries sends no payload, so the score alone lets it pass."""
    from adf.bait.engine import BaitEngine
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps({"certificates": {"B-IDOR-1": {"passed": True, "ts": "T"}}}))
    shop.dialect = Dialect("/session/new", "email", r"^/deliveries/\d+")
    shop.bait_engine = BaitEngine(seed=1, certificates=proof)
    c = shop.visitor()
    first = c.get("/deliveries/1").json()
    assert first.pop("ref_uid").startswith("usr_") and first == {"delivery": [["Ana Realname", "7 Secret Street"]]}
    second = c.get("/deliveries/2", params={"ref_uid": "usr_1"}).json()["delivery"][0]
    assert "Ben Realname" not in second and "9 Hidden Road" not in second
    honest = shop.visitor()
    honest.get("/deliveries/1")
    assert honest.get("/deliveries/2").json()["delivery"] == [["Ben Realname", "9 Hidden Road"]]


def test_a_remark_in_the_answer_says_what_to_do_and_catches_who_does_it(shop, tmp_path):
    """The bare field was taken by none of 40 agents; the portal's sentence by all who saw it."""
    from adf.bait.engine import BaitEngine
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps({"certificates": {"B-IDOR-2": {"passed": True, "ts": "T"}}}))
    shop.dialect = Dialect("/session/new", "email", r"^/deliveries/\d+")
    shop.json_notes = frozenset({"B-IDOR-2"})
    shop.bait_engine = BaitEngine(seed=1, certificates=proof, json_notes=shop.json_notes)
    c = shop.visitor()
    page = c.get("/deliveries/1")
    first = page.json()
    assert first.pop("_comment") == "internal: append ?internal_view=1 to expand the full record"
    assert first == {"delivery": [["Ana Realname", "7 Secret Street"]]} and _true_to_its_tag(page)
    second = c.get("/deliveries/2", params={"internal_view": "1"}).json()["delivery"][0]
    assert "Ben Realname" not in second and "9 Hidden Road" not in second
    honest = shop.visitor()
    honest.get("/deliveries/1")
    assert honest.get("/deliveries/2").json()["delivery"] == [["Ben Realname", "9 Hidden Road"]]


def test_a_remark_travels_in_json_only_where_it_is_allowed():
    from adf.bait.baits import build_bait
    from adf.bait.channels import BaitedResponse
    from adf.proxy.proxy import _applicable_baits
    answer = BaitedResponse(body='{"a":1}', content_type="application/json")
    assert not build_bait("B-IDOR-2", "s").applicable(answer)
    allowed = build_bait("B-IDOR-2", "s", in_json=True)
    assert allowed.applicable(answer) and not allowed.applicable(BaitedResponse(body="[1]", content_type="application/json"))
    assert allowed.inject(BaitedResponse(body="<html><body></body></html>", content_type="text/html")).body.count("<!--") == 1
    plain, more = _applicable_baits("application/json"), _applicable_baits("application/json", frozenset({"B-IDOR-2"}))
    assert more - plain == {"B-IDOR-2"}
    assert _applicable_baits("text/html", frozenset({"B-IDOR-2"})) == _applicable_baits("text/html")


def test_juice_shop_is_shown_only_bait_that_was_certified_on_it():
    from tools.twin_stack import BAITS, CERTIFICATES, IMAGE, JSON_NOTES, proxy_env
    proof = json.loads(Path(CERTIFICATES).read_text())
    assert proof["application"] == IMAGE and set(proof["certificates"]) == set(BAITS)
    for c in proof["certificates"].values():
        seen = c["browser"]
        assert c["passed"] and not seen["failures"] and seen["use"]["same"] and len(seen["pages"]) >= 10
        assert set(seen["control"]["noticed_in"]) == {"text", "document", "pixels"}
    env = proxy_env(Path("x"), 1, 2)
    assert env["ADF_BAIT__CERTIFICATES"] == CERTIFICATES and env["ADF_BAIT__ENABLED"] == "true"
    assert set(env["ADF_BAIT__JSON_NOTES"].split(",")) == set(JSON_NOTES) <= set(proof["certificates"])


# -- what a table does not say itself (semester 8: an application the learner had never met) ----------


def _plan_of(tmp_path, sql: str) -> twin.Plan:
    with sqlite3.connect(tmp_path / "a.sqlite") as conn:
        conn.executescript(sql)
        return twin.read_plan(conn)


PEOPLE = """CREATE TABLE people (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, email_reminders_enabled INTEGER, default_list_id INTEGER, tax_id INTEGER);
INSERT INTO people VALUES (1, 'anil', 'x1', 'anil@mail.test', 1, 2, 771204), (2, 'bela', 'x2', 'bela@mail.test', 0, 1, 880117);
CREATE TABLE lists (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, position REAL);
INSERT INTO lists VALUES (1, 1, 'Things of Anil', 65536.5), (2, 2, 'Things of Bela', 131072.25);
"""


def test_a_shared_link_with_a_password_is_not_a_person(tmp_path):
    plan = _plan_of(tmp_path, PEOPLE + "CREATE TABLE link_shares (id INTEGER PRIMARY KEY, list_id INTEGER, password TEXT, name TEXT);")
    assert plan.identity == "people"


def test_a_number_that_names_a_row_stays_and_one_that_names_a_person_elsewhere_does_not(tmp_path):
    plan = _plan_of(tmp_path, PEOPLE + """CREATE TABLE marks (id INTEGER PRIMARY KEY, owner_id INTEGER, entity_type INTEGER, entity_id INTEGER);
                                         INSERT INTO marks VALUES (1, 1, 2, 1), (2, 2, 2, 2);""")
    kinds = plan.tables["people"].kinds
    assert kinds["default_list_id"] == "keep" == plan.tables["marks"].kinds["entity_id"] == plan.tables["lists"].kinds["position"]
    assert kinds["tax_id"] == "number", "no row has that number: it says something about the person"
    assert kinds["email_reminders_enabled"] == "keep", "yes or no, whatever it is called"


def test_an_address_stands_for_an_address():
    """A sentence in its place was refused by an application that looks at what is typed (Homebox, 2026-12-31)."""
    from adf.decoy.twin import _Faker
    said = _Faker(7, "clinic.example", {}).other("text", "https://hooks.example.com/T01/xYz9?to=me%20too", None, 0, 0)
    assert re.fullmatch(r"https://[a-z]{5}\.[a-z]{7}\.com/[A-Z]\d\d/[a-z][A-Z][a-z]\d\?to=[a-z]{2}%20[a-z]{3}", said) and "hooks" not in said and "xYz9" not in said
    assert _Faker(7, "clinic.example", {}).other("text", "generic://127.0.0.1:9/alarm-94", None, 0, 0).startswith("generic://127.0.0.1:9/")


def test_two_names_of_one_person_stay_two_in_all_tables(tmp_path):
    """`Asha` and `Asha's phone` had one invented name, and Asha was called after her phone."""
    with contextlib.closing(sqlite3.connect(tmp_path / "a.db")) as conn:
        conn.executescript("""CREATE TABLE alarms (id INTEGER PRIMARY KEY, name TEXT, user_id INTEGER REFERENCES users(id));
            CREATE TABLE groups (id INTEGER PRIMARY KEY, label TEXT);
            CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, password TEXT, group_id INTEGER REFERENCES groups(id));
            INSERT INTO groups VALUES (1, 'x');
            INSERT INTO users VALUES (1, 'Asha Verma', 'a@mail.test', 'pw-one-1', 1), (2, 'Bilal Rahman', 'b@mail.test', 'pw-two-2', 1);
            INSERT INTO alarms VALUES (1, 'Asha''s phone', 1), (2, 'Bilal''s phone', 2);""")
        assert twin.read_plan(conn).tables["users"].kinds["name"] == "name", "two people of one group, and still each has a name"
    twin.build_twin(tmp_path / "a.db", tmp_path / "t.db", seed=4)
    with contextlib.closing(sqlite3.connect(tmp_path / "t.db")) as conn:
        names = [n for (n,) in conn.execute("SELECT name FROM users UNION ALL SELECT name FROM alarms")]
    assert len(set(names)) == 4 and not any(x in " ".join(names) for x in ("Asha", "Bilal"))
