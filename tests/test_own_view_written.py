"""
Own view puts a visitor's own words back into the twin's page. How they are written there depends on where they
stand: in a web page `<` is not `<`, and in an address `@` may be `%40` (adf/decoy/twin.py, `for_owner`).

Seen on 2026-12-29, when the requests of recorded AI agents were sent to own view (tools/own_view_replay.py). The
application here writes its pages itself and escapes what people typed, as it should.
"""

from __future__ import annotations

import html
import shutil
import sqlite3
import urllib.parse
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.testclient import TestClient

from adf.decoy import twin
from adf.proxy.dialect import Dialect
from adf.proxy.ownview import OwnView
from tests import test_twin as base
from tests.test_own_view_by_name import _enter

ROWS = [("ruth", "Lamp-5512", "ruth@book.test", 'Ruth "Ru" O\'Dell'), ("omar", "Fern-8841", "omar@book.test", "Omar & Sons")]
SCRIPT = "<img src=x onerror=alert(1)>"


def _database(path: Path) -> Path:
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE people (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, fullName TEXT);
        CREATE TABLE entries (id INTEGER PRIMARY KEY, user_id INTEGER, message TEXT);""")
    c.executemany("INSERT INTO people (username, password, email, fullName) VALUES (?,?,?,?)", ROWS)
    c.execute("INSERT INTO entries (user_id, message) VALUES (2, 'We stayed a week, the tea was good')")
    c.commit(), c.close()
    return path


def _book(path: Path) -> FastAPI:
    app = FastAPI()

    def db(q, *a):
        c = sqlite3.connect(path)
        try:
            rows = c.execute(q, a).fetchall()
            c.commit()
            return rows
        finally:
            c.close()

    def me(request: Request) -> int:
        return int(request.headers.get("authorization", "Bearer x.0.x").split(".")[1].replace("Mg", "2").replace("MQ", "1"))

    @app.post("/people/login")
    async def login(request: Request):
        d = await request.json()
        found = db("SELECT id FROM people WHERE username = ? AND password = ?", d["username"], d["password"])
        return {"token": f"eyJhIjoxfQ.{ {1: 'MQ', 2: 'Mg'}[found[0][0]] }.c2ln"} if found else {}

    @app.post("/entries")
    async def add(request: Request):
        db("INSERT INTO entries (user_id, message) VALUES (?, ?)", me(request), (await request.json())["message"])
        return {"message": "added"}

    @app.get("/book", response_class=HTMLResponse)
    def book():
        return "<ul>" + "".join(f"<li>{html.escape(m)}</li>" for (m,) in db("SELECT message FROM entries ORDER BY id")) + "</ul>"

    @app.get("/me", response_class=HTMLResponse)
    def page(request: Request):
        name, mail = db("SELECT fullName, email FROM people WHERE id = ?", me(request))[0]
        return f'<h1>{html.escape(name)}</h1><a href="/write?to={urllib.parse.quote(mail, safe="")}">{mail}</a>'

    @app.get("/me.json")
    def data(request: Request):
        return dict(zip(("name", "email"), db("SELECT fullName, email FROM people WHERE id = ?", me(request))[0], strict=True))

    @app.get("/home")
    def home(request: Request):
        return RedirectResponse("/of?mail=" + urllib.parse.quote(db("SELECT email FROM people WHERE id = ?", me(request))[0][0], safe=""), 302)

    @app.get("/{rest:path}")
    def nowhere(request: Request):
        said = f"no such page: {request.url.path}?{request.url.query}"
        return PlainTextResponse(said, 404) if "plain" in said else JSONResponse({"error": said}, 404) if "json" in said else \
            HTMLResponse(f"<p>{html.escape(said)}</p>", 404)
    return app


@pytest.fixture
def book(tmp_path, monkeypatch):
    twin.prepare(_database(tmp_path / "book.sqlite"), tmp_path / "twin", seed=5)
    monkeypatch.setattr(base, "_shop", _book)
    proxy = base.build(tmp_path / "twin", tmp_path)
    proxy.dialect = Dialect("/people/login", "username")
    proxy.own_view = OwnView(proxy, {"public_pages": "/book", "name_pages": "/people/login"}.get)
    proxy.meter = proxy.policy = None
    proxy.score_before_forward = False
    #: the same application with nothing in front of it
    proxy.beside = TestClient(_book(Path(shutil.copy(tmp_path / "book.sqlite", tmp_path / "beside.sqlite"))), follow_redirects=False)
    return proxy


def _both(book, name: str = "", password: str = ""):
    out = book.visitor(), book.beside
    for c in out if name else ():
        assert _enter(c, name, password)
    return out


def _page(r) -> str:
    """As a browser reads it: `&#x27;` and `&#39;` are the same letter, `<` and `&lt;` are not."""
    return r.text.replace("&#x27;", "&#39;").replace("&#34;", "&quot;")


def test_words_put_back_into_a_web_page_cannot_become_part_of_it(book):
    """An entry in a guest book is shown to everybody. The application escapes it; the proxy must not undo that."""
    for c in _both(book, "ruth", "Lamp-5512"):
        assert c.post("/entries", json={"message": SCRIPT}).status_code == 200
    book.own_view._due = 0.0                 # what is public is read again every so many seconds
    reader = book.visitor().get("/book")
    assert "<img" not in reader.text and html.escape(SCRIPT) in reader.text
    assert _page(reader) == _page(book.beside.get("/book"))


@pytest.mark.parametrize("name, password", [r[:2] for r in ROWS])
def test_ones_own_page_is_the_applications_letter_by_letter(book, name, password):
    mine, there = _both(book, name, password)
    assert _page(mine.get("/me")) == _page(there.get("/me")), "a quote, an ampersand, and an address inside a link"
    assert mine.get("/me.json").json() == there.get("/me.json").json(), "and still JSON with a quote in the name"
    assert mine.get("/home", follow_redirects=False).headers["location"] == there.get("/home").headers["location"]


def test_ones_own_words_are_shown_escaped_too(book):
    """Before anybody else could see them: the page of the one who typed them already ran the script."""
    mine, there = _both(book, "ruth", "Lamp-5512")
    for c in (mine, there):
        c.post("/entries", json={"message": SCRIPT})
        c.post("/entries", json={"message": "Tom & \"Jerry\" <3"})
    assert "<img" not in mine.get("/book").text and _page(mine.get("/book")) == _page(there.get("/book"))


def test_a_line_break_put_back_into_a_header_starts_no_other_header():
    said = twin._writer("text/uri-list")("x\r\nSet-Cookie: a=b")
    assert "\r" not in said and "\n" not in said


@pytest.mark.parametrize("query", [
    "mail=omar@book.test", "mail=omar%40book.test", "mail=omar%40book.test&then=/a/b&x=~y", "next=%2Fa%2Fb&mail=omar@book.test&flag",
    "who=Omar+%26+Sons", "who=Omar%20%26%20Sons", "json=1&mail=omar%40book.test", "plain=1&mail=omar@book.test"])
def test_what_stood_in_the_address_comes_back_as_it_was_written(book, query):
    """The address of another person was answered with an invented one: who types it sees that this is a decoy."""
    mine, there = _both(book)
    assert mine.get(f"/nowhere?{query}").text.replace("&#x27;", "&#39;") == there.get(f"/nowhere?{query}").text


@pytest.mark.parametrize("query", ["username=ruth&password=Lamp-5512", "json&password=Lamp-5512&then=x", "old=Lamp%2D5512&new=x"])
def test_ones_own_password_in_an_address_comes_back_as_typed(book, query):
    """The page said the invented one instead."""
    mine, there = _both(book, "ruth", "Lamp-5512")
    assert mine.get(f"/nowhere?{query}").text.replace("Lamp-5512", "Lamp%2D5512") == there.get(f"/nowhere?{query}").text.replace("Lamp-5512", "Lamp%2D5512")
    assert "Lamp-5512" not in urllib.parse.unquote(" ".join(book.transport.told)), "and the twin was not told"


def test_an_address_is_sent_on_as_it_came(book):
    mine, there = _both(book)
    for path in ("/a[1]|b^c", "/a%5B1%5D", "/a(b)'c", "/a%20b;c=d,e"):
        assert mine.get(path).text == there.get(path).text
    assert [str(p) for p in book.transport.told if "[1]" in p], "not as %5B1%5D"


def test_the_twin_is_still_never_told(book):
    """What somebody the proxy knows writes of themselves. A stranger's words go there as typed: to treat them otherwise
    would tell a right guess from a wrong one (tests/test_two_identities.py)."""
    c = book.visitor()
    assert _enter(c, "omar", "Fern-8841")
    for query in ("mail=omar@book.test", "mail=omar%40book.test", "who=Omar+%26+Sons", "a=%6fmar%40book.test", "omar@book.test"):
        c.get(f"/nowhere?{query}")
    asked = urllib.parse.unquote_plus(" ".join(book.transport.told))
    assert "/nowhere" in asked
    assert "omar@book.test" not in asked and "Omar & Sons" not in asked and "Fern-8841" not in asked
    assert not any("/nowhere" in str(s[1]) for s in book.transport.seen if s[0] == "target")
