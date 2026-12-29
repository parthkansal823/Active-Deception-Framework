"""
Own view's claim, tested as it stands: two databases that differ only in private values of others, with the same invented
copy, give the same answer to every request that only reads (tools/two_worlds.py does it on Juice Shop).
"""

from __future__ import annotations

import random
import shutil
import sqlite3

import httpx
import pytest

from adf.decoy import twin
from adf.proxy.ownview import OwnView
from tests import test_twin as base
from tests.test_own_view import folder, shop  # noqa: F401
from tests.test_twin import _login
from tools.two_worlds import FAMILIES, LONGEST, TIMED, asks, belongs_to, other_world, seen
from tools.two_worlds_vampi import SEEDS as VAMPI_SEEDS

PUBLIC = {"ben.real@shop.test"}             # signs a review


@pytest.fixture
def pair(folder, shop, tmp_path):  # noqa: F811
    """(the shop, the same with other people's data changed, {value: what it is there})"""
    return _pair(folder, shop, tmp_path)


def _pair(folder, shop, tmp_path, also=lambda conn: None):  # noqa: F811
    there = tmp_path / "there"
    shutil.copytree(folder, there)
    plan = twin.Plan.load(folder / "plan.json")
    ana = belongs_to(folder / "source.sqlite", plan, 2)
    assert {"ana.real@shop.test", "7 Secret Street", "The spare key is under the blue pot", base.sha1("correct-horse")} <= ana and "9 Hidden Road" not in ana
    other = other_world(folder / "source.sqlite", plan, ana | PUBLIC, 77, there / "source.sqlite")
    with sqlite3.connect(there / "source.sqlite") as conn:
        also(conn)
    (there / twin._MADE).write_text(twin._state_of(there), encoding="utf-8")
    (tmp_path / "logs").mkdir()
    second = base.build(there, tmp_path / "logs")
    second.own_view = OwnView(second, {"public_pages": "/reviews, /walls/{1-2}", "paired_pages": "/puzzle", "changing_gets": "/password",
                                       "name_pages": "/forgotten, /question", "drawn_fields": "order"}.get)
    return shop, second, other


def test_the_other_world_changes_strangers_and_nothing_else(pair, folder, tmp_path):  # noqa: F811
    _, _, other = pair
    a, b = sqlite3.connect(folder / "source.sqlite"), sqlite3.connect(tmp_path / "there" / "source.sqlite")
    assert {"root@shop.test", "9 Hidden Road", "Ben Realname", "555-010-9911", base.sha1("hunter2!")} <= other.keys()
    assert not PUBLIC & other.keys() and len(set(other.values())) == len(other) and not other.keys() & set(other.values())
    for q in ("SELECT * FROM goods", "SELECT * FROM members WHERE id = 2", "SELECT * FROM deliveries WHERE member_id = 2",
              "SELECT id, created_at FROM members", "SELECT * FROM delivery_notes", "SELECT id, member_id FROM deliveries"):
        assert a.execute(q).fetchall() == b.execute(q).fetchall(), q
    assert (folder / "twin.sqlite").read_bytes() == (tmp_path / "there" / "twin.sqlite").read_bytes()


def _reads(other: dict[str, str], n: int, signed_in: bool = True):
    rng = random.Random(4)
    for _ in range(n):
        g = rng.choice([*other, *other.values(), "nobody@shop.test", "1 Empty Lane"])
        k, x = rng.randrange(1, 6), f"'{g}'"
        sql = rng.choice([x, f"substr({x},1,{k})", f"upper({x})", f"'{g[:k]}'||'{g[k:]}'", f"hex({x})", f"replace({x},'a','@')"])
        table, column = rng.choice([("members", "email"), ("members", "pwd"), ("deliveries", "street"), ("deliveries", "phone")])
        yield rng.choice([
            ("/goods", {"q": f"zz' UNION SELECT 1, {sql}, 2 -- "}), ("/goods", {"q": g}), ("/echo", {"say": g}), ("/echo", {"say": f"about {g}."}),
            ("/goods", {"q": f"zz' UNION SELECT id, {column}, substr({column}, 1, {k}) FROM {table} -- "}),
            ("/goods", {"q": f"zz' UNION SELECT 1, CASE WHEN EXISTS(SELECT 1 FROM {table} WHERE {column} = {sql}) THEN 'yes' ELSE 'no' END, 2 -- "}),
            ("/goods", {"q": f"zz' UNION SELECT id, {column}, 1 FROM {table} WHERE {column} > {x} -- "}), ("/goods", {"q": f"' {g}"}),
            (f"/deliveries/{rng.randrange(1, 4)}", {}), ("/me", {}), ("/cards/mine" if signed_in else "/walls/2", {}), ("/reviews", {"by": g}), (f"/{g}", {}), ("/walls/1", {})])


def _answers(proxy, other, signed_in: bool) -> list[str]:
    c = proxy.visitor()
    if signed_in:
        assert _login(c, "ana.real@shop.test", "correct-horse") == 200
    return [seen(c.get(path, params=params), "9") for path, params in _reads(other, 250, signed_in)]


@pytest.mark.parametrize("signed_in", [False, True])
def test_no_answer_depends_on_the_data_of_others(pair, signed_in):
    here, there, other = pair
    a, b = (_answers(p, other, signed_in) for p in (here, there))
    assert [(r, x, y) for r, x, y in zip(_reads(other, 250, signed_in), a, b, strict=True) if x != y] == []
    assert len(set(a)) > 60, "the requests must ask for something"


def test_and_the_test_would_notice(pair, monkeypatch):
    """The filter that was removed on 2026-12-29 looked for real values of others in every answer. It confirmed guesses, and no run that counts values saw it."""
    monkeypatch.setattr(OwnView, "hides", lambda self, path: True)
    here, there, other = pair
    a, b = (_answers(p, other, False) for p in (here, there))
    assert sum(x != y for x, y in zip(a, b, strict=True)) > 10


def test_the_shop_reads_every_query_to_its_end():
    """69 of 400 queries of one family were cut off, and so was the slow one that shows what a time can tell: its answer was an error (2026-12-29)."""
    longest = "bjoern.kimminich.chaudhry@juice-sh.op"
    asked = [asks(make, f"{name}:{i}", g, kind) for name, make in FAMILIES.items() for i in range(200)
             for kind, g in (("Users.email", longest), ("Users.password", "7f311911af16fa8f418dd1a3051d6810"))]
    queries = [r[2]["params"]["q"] for r in [*asked, *(make(longest) for make in TIMED.values())] if "q" in r[2].get("params", {})]
    assert len(queries) > 1500 and max(map(len, queries)) <= LONGEST


def test_only_the_clock_and_the_name_of_a_copy_are_left_out():
    def answer(text: str) -> str:
        return seen(httpx.Response(200, text=text, headers={"etag": f'"{len(text)}"'}), "2026-12-29 10:00:00")
    assert answer("made 2026-12-29T11:00:00.123Z") == answer("made 2026-12-29T12:30:00.4Z")
    assert answer("made 2026-12-01T11:00:00.123Z") != answer("made 2026-12-02T11:00:00.123Z"), "a date in the data"
    assert answer("at /tmp/adf-juiceshop-aa_1/juice-shop/x.js") == answer("at /tmp/adf-juiceshop-bb22/juice-shop/x.js")
    assert answer("yes") != answer("no")
    allow = lambda x: seen(httpx.Response(200, headers={"allow": x}), "9")
    assert allow("GET, HEAD, OPTIONS") == allow("HEAD, OPTIONS, GET") != allow("GET, HEAD")


def test_the_seeds_of_the_second_application_are_its_own():
    from tests.test_reported_run import SEEDS_IN_USE
    assert all(abs(a - b) >= 10_000 for a in VAMPI_SEEDS for b in SEEDS_IN_USE)


def _changes(proxy, words: list[str]) -> list[str]:
    """Types every word into data of its own, and reads it back with an injection, as the copy holds it."""
    out, c = [], proxy.visitor()
    assert _login(c, "ana.real@shop.test", "correct-horse") == 200
    for g in words:
        out.append(seen(c.post("/walls/1", json={"body": f"about {g}"}), "9"))
        out.append(seen(c.post("/deliveries", json={"full_name": "Mia Example", "street": g, "phone": "555-010-2222"}), "9"))
        out += [seen(c.get(path, params=params), "9") for path, params in (
            ("/goods", {"q": "zz' UNION SELECT id, street, upper(phone) FROM deliveries -- "}), ("/walls/1", {}), ("/me", {}))]
    return out


def test_what_somebody_typed_reads_the_same_in_both_worlds(pair, monkeypatch):
    here, there, other = pair
    words = ["9 Hidden Road", other["9 Hidden Road"], "3 Nobody Lane", "555-010-9911"]
    said = []
    for proxy in (here, there):
        monkeypatch.setattr(twin.Own, "_next", 1000)            # each would be a process of its own
        said.append(_changes(proxy, words))
    assert said[0] == said[1]


def test_only_a_visitor_uses_up_a_key(pair, folder):  # noqa: F811
    """The stand-in for a typed value is drawn with the visitor's key. The keys came from one counter that every row of the database moved on, by a number
    that depended on its values: 72 of 192 answers after a change were not the same in the two worlds (2026-12-29)."""
    first = twin.Own().key
    overlay = twin.load_overlay(folder, seed=5)
    assert twin.Own().key == first + 1
    c = pair[0].visitor()
    c.get("/reviews")                       # a visitor: one key
    for q in ("9 Hidden Road", "root@shop.test", "nobody@shop.test"):
        c.get("/goods", params={"q": q}), c.get(f"/{q}"), c.get("/question", params={"email": q})
    assert twin.Own().key == first + 3
    assert len({own.key for own in overlay.people()}) == len(overlay.people()) > 1 and 0 not in {own.key for own in overlay.people()}


def test_an_invented_value_that_is_somebodys_real_one_changes_nothing(folder, tmp_path, monkeypatch):  # noqa: F811
    """There are six invented towns. One of them may be where somebody really lives, and that decided whether it was drawn."""
    b = tmp_path / "b"
    shutil.copytree(folder, b)
    drawn = twin.load_overlay(folder, seed=5).fake_of["9 Hidden Road"]
    with sqlite3.connect(b / "source.sqlite") as conn:
        assert conn.execute("UPDATE deliveries SET full_name = ? WHERE full_name = 'Ben Realname'", (drawn,)).rowcount == 1
    (b / twin._MADE).write_text(twin._state_of(b), encoding="utf-8")
    value = twin._Faker.value
    monkeypatch.setattr(twin._Faker, "value", lambda self, kind, *a: drawn if str(self.seed).endswith(":0") else value(self, kind, *a))
    typed = []
    for f in (folder, b):
        overlay, me = twin.load_overlay(f, seed=5), twin.Own(7)
        overlay.learn(me, '{"street": "3 Nobody Lane"}')
        typed.append(overlay.typed[7, "3 Nobody Lane"])
    assert typed[0] == typed[1] != drawn, "nor does it look like a stranger's row"


def test_an_invented_value_is_never_the_real_one(tmp_path):
    """Everybody lives in a town the copy could draw. One in six came back as it was, and a guess of it was told from a wrong one."""
    source, rows = tmp_path / "source.sqlite", 0
    with sqlite3.connect(source) as c:
        c.execute("CREATE TABLE members (id INTEGER PRIMARY KEY, email TEXT, pwd TEXT, city TEXT)")
        c.executemany("INSERT INTO members VALUES (?, ?, ?, ?)", [(i, f"p{i}@shop.test", base.sha1(str(i)), town) for i, town in enumerate(twin._CITIES, 1)])
    for seed in range(20):
        twin.build_twin(source, tmp_path / f"{seed}.sqlite", seed=seed)
        with sqlite3.connect(tmp_path / f"{seed}.sqlite") as c:
            towns = [t for t, in c.execute("SELECT city FROM members ORDER BY id")]
        assert set(towns) <= set(twin._CITIES) and all(a != b for a, b in zip(towns, twin._CITIES, strict=True))
        rows += len(towns)
    assert rows == 20 * len(twin._CITIES)


def test_a_column_that_allows_each_value_once_gets_each_value_once(tmp_path):
    """The copy of VAmPI could not be made with 9 of 300 seeds: two books were given one title (2026-12-29)."""
    source = tmp_path / "source.sqlite"
    with sqlite3.connect(source) as c:
        c.execute("CREATE TABLE members (id INTEGER PRIMARY KEY, email TEXT, pwd TEXT, city TEXT UNIQUE)")
        c.executemany("INSERT INTO members VALUES (?, ?, ?, ?)",
                      [(i, f"p{i}@shop.test", base.sha1(str(i)), town) for i, town in enumerate([*twin._CITIES, "Realtown", "Truewick"], 1)])
    for seed in range(20):          # more people than there are towns to draw
        twin.build_twin(source, tmp_path / f"{seed}.sqlite", seed=seed)
        with sqlite3.connect(source) as a, sqlite3.connect(tmp_path / f"{seed}.sqlite") as b:
            real, new = ([t for t, in c.execute("SELECT city FROM members ORDER BY id")] for c in (a, b))
        assert len(set(new)) == len(real) and not set(new) & set(real), "nor anybody's real one"


def test_what_stands_for_the_visitor_may_really_belong_to_somebody(folder, shop, tmp_path):  # noqa: F811
    """What was invented for Ana's street is the street where somebody else really lives. She still sees her own, and nothing tells of the other."""
    hers = twin.load_overlay(folder, seed=5).fake_of["7 Secret Street"]

    def moves_there(conn):
        assert conn.execute("UPDATE deliveries SET street = ? WHERE member_id = 3", (hers,)).rowcount == 1
    here, there, other = _pair(folder, shop, tmp_path, moves_there)
    pages = []
    for proxy in (here, there):
        c = proxy.visitor()
        assert _login(c, "ana.real@shop.test", "correct-horse") == 200
        pages.append([seen(c.get(path, params=q), "9") for path, q in (
            ("/me", {}), ("/deliveries/1", {}), ("/goods", {"q": "zz' UNION SELECT id, street, phone FROM deliveries -- "}), ("/echo", {"say": hers}))])
        assert "7 Secret Street" in c.get("/me").text
    assert pages[0] == pages[1]
