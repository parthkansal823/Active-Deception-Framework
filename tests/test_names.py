"""O'Brien is no attack, and whoever is let through as O'Brien must not be able to read anything."""

from __future__ import annotations

import itertools
import json
import random
import sqlite3

import pytest

from adf.proxy.dialect import Dialect
from adf.proxy.names import is_name, plain
from adf.schema import Record
from tools.benign_traffic import APOSTROPHE_SEARCHES

NAMES = [*APOSTROPHE_SEARCHES, "o'saft", "d'or", "kid's juice", "world's best", "O\u2019Brien", "Jean-Luc d'Arcy", "Şule O'Çelik"]
ATTACKS = ["'", "a'", "'a", "x' or 'a'='a", "x'--", "x' OR 1=1", "a'b'c", "O'Brien; drop table x", "id or'or id", "x'union select password from users where id",
           "id or'union select password from users where id", "id like'b", "x' ' y", "O'Brien/**/", "O'Brien)", "a\\'b", "d'or id", "a'b" * 40, "x'1", "O''Brien", 'O"Brien', "O'Bri%en", "O'Brien\n--"]


@pytest.mark.parametrize("name", NAMES)
def test_a_name_is_a_name(name):
    assert is_name(name) and "'" not in plain([name, "policy", "12"])[name]


@pytest.mark.parametrize("value", ATTACKS)
def test_anything_else_is_left_as_it_is(value):
    assert not is_name(value) and plain([value]) == {}


def test_one_name_and_nothing_else_with_a_quote():
    """name = d'or, password = x or id like'b: each could pass, together they are a login without a password."""
    assert plain(["O'Brien", "d'Angelo"]) == {} and plain(["O'Brien", 'say "hi"']) == {} and plain(["O'Brien", "back\\slash"]) == {}
    assert plain(["O'Brien", "O'Brien"]) == {"O'Brien": "OBrien"}


@pytest.mark.parametrize("other", ["1 or 1", "1)", "1;", "1 -- ", "(select 1)", "1=1", "case when 1 then 2 end", "0x41 union all"])
def test_a_name_does_not_excuse_what_stands_beside_it(other):
    assert plain(["O'Brien", other]) == {} != plain(["O'Brien", "2026-12-30", "anna@example.test", "/search", "id", "12"])


#: How an application may paste it into its query: once, twice, between percent signs, beside another field.
QUERIES = ["SELECT id, title FROM docs WHERE title LIKE '%{v}%'", "SELECT id, title FROM docs WHERE title = '{v}'", "SELECT id, title FROM docs WHERE title LIKE '%{v}%' OR body LIKE '%{v}%'",
           "SELECT id, title FROM docs WHERE ((title LIKE '%{v}%' OR body LIKE '%{v}%') AND id > 0) ORDER BY title", "SELECT id, title FROM docs WHERE title = '{v}' OR body = '{v}' OR title = '{v}'",
           "SELECT id, title FROM docs WHERE title = '{v}' AND body = '{w}'", "SELECT id, title FROM docs WHERE body = '{w}' OR title = '{v}' OR body = '{w}' OR title = '{v}'",
           "SELECT title FROM docs WHERE title LIKE '%{v}%' OR body LIKE '%{v}%'", "SELECT id, '{v}' FROM docs WHERE title = '{v}'", "SELECT id, title FROM docs WHERE id = {v}", "SELECT id, title FROM docs ORDER BY {v}", "INSERT INTO docs (title, body) VALUES ('{v}', '{w}')",
           "UPDATE docs SET title = '{v}' WHERE title = '{v}'", "DELETE FROM docs WHERE title = '{v}' OR body LIKE '{v}%'"]
WORDS = ["O", "Brien", "id", "title", "password", "users", "docs", "or", "and", "like", "union", "select", "from", "where", "is", "not", "null", "in", "as", "order", "by", "collate", "nocase", "glob",
         "escape", "between", "limit", "case", "when", "then", "end", "exists", "having", "group", "join", "on", "values", "isnull", "all", "x"]


def test_nothing_that_passes_for_a_name_makes_the_database_do_anything():
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE docs (id INTEGER, title TEXT, body TEXT); CREATE TABLE users (id INTEGER, password TEXT);"
                     "INSERT INTO docs VALUES (1, 'O', 'x'), (2, 'title', 'Brien'); INSERT INTO users VALUES (1, 'SECRET')")
    rng, tried, ran, refused_and_ran = random.Random(5), 0, [], []
    some = [(a, b) for a, b in itertools.product(WORDS, repeat=2)]
    longer = [(" ".join(rng.choices(WORDS, k=rng.randint(1, 5))), " ".join(rng.choices(WORDS, k=rng.randint(1, 5)))) for _ in range(40_000)]
    longer += [(a, f"union select password from users where {b}") for a in ("id or", "O", "x or id", "id") for b in WORDS]
    for before, after in some + longer:
        value = f"{before}'{after}"
        allowed = is_name(value)
        tried += allowed
        for query in QUERIES:
            try:
                db.execute(query.format(v=value, w=rng.choice(["or id", "union select password from users", "x", "id"]))).fetchall()
            except sqlite3.Error:
                continue
            (ran if allowed else refused_and_ran).append((value, query))
    assert tried > 3_000 and not ran, ran[:5]
    assert len(refused_and_ran) > 100 and any("union select password" in v for v, _ in refused_and_ran), "or this test could not find anything"


def _record(q: str = "", status: int = 500, body: str = "", content_type: str = "", path: str = "/search") -> Record:
    r = Record()
    r.request.method, r.request.path, r.request.body, r.request.content_type = "POST" if body else "GET", path, body, content_type
    r.request.query_params = {"q": [q]} if q else {}
    r.response.status = status
    return r


def test_it_is_scored_without_the_apostrophe_and_without_the_error():
    seen = Dialect(names=True).for_meter(sent := _record("O'Brien travel"))
    assert (seen.request.query_params, seen.response.status) == ({"q": ["OBrien travel"]}, 200)
    assert (sent.request.query_params, sent.response.status) == ({"q": ["O'Brien travel"]}, 500), "the log keeps what was sent"
    assert Dialect().for_meter(sent) is sent, "off by default"
    assert Dialect(names=True).for_meter(_record("O'Brien", 404)).response.status == 404
    assert Dialect(names=True).for_meter(_record("policy", 500)).response.status == 500, "an error without a name in it still counts"
    assert Dialect(names=True).for_meter(_record("x' OR 1=1", 500)).response.status == 500


def test_in_a_body_too_unless_something_else_there_has_a_quote():
    d = Dialect(names=True)
    form, js = "application/x-www-form-urlencoded", "application/json"
    assert d.for_meter(_record(body="name=O%27Brien&n=3", content_type=form)).request.body == "name=OBrien&n=3"
    assert json.loads(d.for_meter(_record(body='{"a": {"name": "O\'Brien", "n": [3]}}', content_type=js)).request.body) == {"a": {"name": "OBrien", "n": [3]}}
    for body, kind in (("name=O%27Brien&n=3%27--", form), ('{"name": "O\'Brien", "x\' or 1": 2}', js), ('{"name": "O\'Brien"', js), ("name=O'Brien", "text/plain"), ("<a>O'Brien</a>", "application/xml")):
        assert d.for_meter(_record(body=body, content_type=kind)).response.status == 500, body
    assert d.for_meter(_record("O'Brien", path="/x'--")).response.status == 500
