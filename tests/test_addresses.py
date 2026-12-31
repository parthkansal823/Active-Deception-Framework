"""One page, however its address is written: a shop that takes them all for the same, as Express does, with own view before it (semester 8)."""

import asyncio
import json
from urllib.parse import quote, unquote

import pytest

from adf.addresses import at_the_door, leads_elsewhere, like, page_of, same_page, tidy, without_dots
from adf.logstore import lines_of
from adf.protect.breach import Sent, from_log
from adf.protect.judge import Declared
from adf.proxy.dialect import Dialect
from adf.proxy.locks import Lock, save
from adf.schema import Record
from tests import test_own_view as own
from tests.test_nothing_unwritten import _with_locks
from tests.test_own_view import ANA, BEN, folder, shop  # noqa: F401

WAYS = [lambda p: p, lambda p: p + "/", lambda p: "/" + p, lambda p: p.upper(), lambda p: p.title() + "//"]


@pytest.fixture
def express(monkeypatch, request):
    plain = own._shop

    def _takes_them_all(*a, **k):
        app = plain(*a, **k)

        async def asked(scope, receive, send):
            if scope["type"] == "http":
                path = page_of(scope["path"])
                scope = {**scope, "path": path, "raw_path": quote(path).encode()}
            await app(scope, receive, send)
        return asked
    monkeypatch.setattr(own, "_shop", _takes_them_all)
    out = request.getfixturevalue("shop")
    out.meter = out.policy = None               # nobody is moved: own view alone
    out.score_before_forward = False
    return out


def _at(c, method, path, **k):
    """The client of the tests would take //goods for a host."""
    return c.request(method, "http://testserver" + path, **k)


@pytest.mark.parametrize("way", WAYS)
def test_an_injected_login_does_not_reach_the_application(express, way):
    c = express.visitor()
    r = _at(c, "POST", way("/session/new"), json={"email": f"{ANA[1]}' OR 1=1 -- ", "password": "x"})
    assert not [p for p in express.asked("target") if page_of(p) == "/session/new"], r.text
    assert ANA[1] not in r.text


@pytest.mark.parametrize("way", WAYS)
def test_whoever_signs_in_there_sees_what_is_theirs(express, way):
    c = express.visitor()
    r = _at(c, "POST", way("/session/new"), json={"email": ANA[1], "password": ANA[2]})
    assert r.status_code == 200
    c.headers["authorization"] = f"Bearer {r.json()['token']}"
    assert _at(c, "GET", way("/me")).json()["email"] == ANA[1]


@pytest.mark.parametrize("way", WAYS)
def test_what_everybody_may_see_is_seen(express, way):
    c = express.visitor()
    real = c.get("/reviews").json()
    assert any(BEN[1] in str(x) for x in real) and _at(c, "GET", way("/reviews")).json() == real


@pytest.mark.parametrize("way", WAYS)
def test_a_password_is_changed_by_a_question(express, way):
    """`changing_gets`: else it would be asked of the copy alone, and the visitor told that all is well."""
    c = express.visitor()
    c.headers["authorization"] = f"Bearer {_at(c, 'POST', '/session/new', json={'email': ANA[1], 'password': ANA[2]}).json()['token']}"
    assert _at(c, "GET", way("/password"), params={"current": ANA[2], "new": "another-1", "repeat": "another-1"}).status_code == 200
    assert express.real("SELECT pwd FROM members WHERE id = 2") == [(own.sha1("another-1"),)]


@pytest.mark.parametrize("path, page", [("/a/", "/a"), ("//a//b/", "/a/b"), ("/A/B", "/a/b"), ("/", "/"), ("//", "/"), ("", ""), ("/a", "/a")])
def test_the_name_of_a_page(path, page):
    assert page_of(path) == page and same_page(path, page) is bool(page)


@pytest.mark.parametrize("asked, meant", [("@somebody.test/x", "/@somebody.test/x"), (".somebody.test/x", "/.somebody.test/x"), ("http://somebody.test/reviews", "/reviews"), ("HTTPS://a:b@c/reviews", "/reviews"),
                                          ("http://somebody.test", "/"), ("*", "/*"), ("reviews", "/reviews"), (":81/x", "/:81/x"), ("%40somebody.test/x", "/@somebody.test/x")])
def test_the_proxy_asks_nobody_but_the_site(express, asked, meant):
    """`GET @somebody.test/x` put behind `http://127.0.0.1:3000` is a request to somebody.test, from inside. Not every server refuses such a line."""
    app = express.visitor().app
    asyncio.run(_raw(app, "GET", "/goods"))         # so that what everybody may see has been read
    express.transport.seen.clear()
    asyncio.run(_raw(app, "GET", asked))            # the copies are the only two hosts there are: anything else is a KeyError
    assert {unquote(s[1]) for s in express.transport.seen} == {meant}
    assert json.loads(list(lines_of(express.log.path))[-1])["request"]["path"] == unquote(asked)


@pytest.mark.parametrize("headers, query, body", [({"x-http-method-override": "DELETE"}, "", b""), ({"X-HTTP-Method": "delete"}, "", b""), ({}, "?_method=DELETE", b""), ({}, "?%5fmethod=delete", b""),
                                                   ({"content-type": "application/x-www-form-urlencoded"}, "", b"a=1&_method=delete"), ({"content-type": "application/json"}, "", b'{"a": 1, "_method" : "DELETE"}'),
                                                   ({"content-type": "multipart/form-data; boundary=b"}, "", b'--b\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--b--\r\n')])
def test_a_lock_knows_which_method_is_meant(folder, tmp_path, headers, query, body):  # noqa: F811
    """Whether the application takes it so is not ours to know."""
    proxy = _with_locks(folder, tmp_path)
    save([Lock("DELETE", "/deliveries/*", "path", "2", "deliveries", "id", guest=True)], tmp_path / "locks.json")
    proxy.locks.read()
    c = proxy.visitor()
    _at(c, "POST", "/deliveries/1")
    _at(c, "POST", "/deliveries/1" + query, headers=headers, content=body)
    plain, meant = [s[1].partition("?")[0] for s in proxy.transport.seen if s[0] == "target"][-2:]
    assert plain == "/deliveries/1" and meant != plain, "it is asked for somebody else's no more"


@pytest.mark.parametrize("name", ["X-Original-URL", "x-rewrite-url"])
def test_no_header_leads_to_another_page(name):
    assert leads_elsewhere(name, "/deliveries/1", "/") and leads_elsewhere(name, "https://x/deliveries/1?a=1", "/a") and leads_elsewhere(name, "deliveries/1", "/")
    assert not leads_elsewhere(name, "/a%20b/?q=1", "/a b") and not leads_elsewhere(name, "http://x/", "/") and not leads_elsewhere("referer", "/deliveries/1", "/")


def test_and_such_a_header_does_not_go_on(express):
    c = express.visitor()
    heard = []
    one = express.transport.handle_async_request

    async def hears(request):
        heard.append(dict(request.headers))
        return await one(request)
    express.transport.handle_async_request = hears
    c.get("/goods", headers={"X-Original-URL": "/deliveries/1", "X-Rewrite-URL": "/goods", "X-Else": "1"})
    assert heard and all("x-original-url" not in h and h.get("x-rewrite-url") == "/goods" for h in heard if "x-else" in h) and any("x-else" in h for h in heard)


def test_dots():
    for sent, meant in {"/a/../b": "/b", "/../../b": "/b", "/a/./b/": "/a/b/", "/a/b/..": "/a/", "/a/..": "/", "/.well-known/x": "/.well-known/x", "/a/..b": "/a/..b", "/.../a": "/.../a", "/a/..;x/b": "/b", "/a.b": "/a.b", "/": "/", "": ""}.items():
        assert without_dots(sent) == meant, sent
    plain = {"path": "/.well-known/a b", "raw_path": b"/.well-known/a%20b"}
    assert at_the_door(plain) is plain and at_the_door({"path": "/x/../a b", "raw_path": b"/x/../a%20b"}) == {"path": "/a b", "raw_path": b"/a%20b", "adf_as_sent": "/x/../a b"}


def test_two_pages_stay_two():
    assert not same_page("/a/b", "/ab") and not same_page("/a", None) and not same_page("/a", "") and not same_page("/", "") and tidy("/People/Amara/") == "/People/Amara"
    assert like("//FTP/x.md", "/ftp/*") and like("/a/7/b/", "/a/*/b") and like("/x", "*") and not like("/ftp", "/ftp/*")


def test_the_detector_and_the_judge_see_the_same_page():
    d = Dialect("/rest/user/login", "email", second=True)
    for way in WAYS:
        r = Record(ts="2027-01-01T00:00:00+00:00")
        r.request.method, r.request.path, r.request.content_type = "POST", way("/rest/user/login"), "application/json"
        r.request.body = json.dumps({"email": "' OR 1=1--", "password": "x"})
        said = d.for_meter(r)
        assert said.request.path == "/login" and said.request.query_params["username"] == ["' OR 1=1--"] and d.surface(r.request.path) == "/login"
    pages = Declared("/feedback, =/status, /people/{name}", closed="/people/_all")
    get = lambda path: Sent("s", "GET", path)
    assert all(pages.shows(get(w("/feedback"))) and pages.shows_among_others(get(w("/status"))) and not pages.shows_among_others(get(w("/people/_all"))) for w in WAYS)


async def _raw(app, method: str, path: str, headers: dict | None = None, body: bytes = b"") -> tuple[int, bytes]:
    """As somebody sends it who writes the first line by hand. httpx, like a browser, takes the dots out before."""
    sent, came = [], [{"type": "http.request", "body": body, "more_body": False}, {"type": "http.disconnect"}]

    async def receive():
        return came.pop(0)

    async def send(message):
        sent.append(message)
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http", "path": unquote(path), "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"host", b"testserver"), (b"user-agent", b"Mozilla/5.0")] + [(k.encode(), v.encode()) for k, v in (headers or {}).items()], "client": ("127.0.0.1", 5), "server": ("testserver", 80)}
    await app(scope, receive, send)
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


DOTS = ["/x/..{}", "/.{}", "/x/y/../..{}", "/x/%2e%2e{}", "/%2E{}", "/x/.%2e{}", "/x/..;a=1{}", "/..{}"]


@pytest.mark.parametrize("way", DOTS)
def test_dots_lead_past_no_lock(folder, tmp_path, way):  # noqa: F811
    proxy = _with_locks(folder, tmp_path)
    app = proxy.visitor().app
    assert b"Realname" not in asyncio.run(_raw(app, "GET", "/deliveries/1"))[1], "the lock itself"
    status, said = asyncio.run(_raw(app, "GET", way.format("/deliveries/1")))
    assert b"Realname" not in said, said
    log = [json.loads(x) for x in lines_of(proxy.log.path)]
    assert log[-1]["request"]["path"] == unquote(way.format("/deliveries/1")), "the log says what was sent"
    assert from_log([proxy.log.path], everybody=True)[-1].path == "/deliveries/1", "and whoever asks again asks for the same page"


@pytest.mark.parametrize("way", DOTS)
def test_nor_to_the_log_in_page(express, way):
    app = express.visitor().app
    asyncio.run(_raw(app, "POST", way.format("/session/new"), {"content-type": "application/json"}, json.dumps({"email": f"{ANA[1]}' OR 1=1 -- ", "password": "x"}).encode()))
    assert not [p for p in express.asked("target") if "session" in p]
