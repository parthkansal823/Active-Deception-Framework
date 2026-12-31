"""Whatever a visitor sends, it stands in the log. A scanner recorded by others (tools/recorded_eval.py) sent one byte that is no UTF-8: the application did what it was asked,
the proxy broke before it had written anything down, and neither `breach` nor `judge` would ever have heard of it."""

import asyncio
import base64
import contextlib
import json
import random
import sqlite3
import urllib.parse

import httpx
import pytest

from adf import nested
from adf.decoy import twin
from adf.logstore import LogStore, lines_of
from adf.protect.breach import from_log
from adf.proxy.locks import Lock, Locks, save
from adf.schema import Record
from tests import test_twin as base
from tests.test_own_view import folder, shop  # noqa: F401
from tests.test_twin import UNION

JSON = {"content-type": "application/json"}
FORM = {"content-type": "application/x-www-form-urlencoded"}
_bytes = base64.urlsafe_b64encode(b'{"id":2,"name":"\xed\xa0\x80"}').decode().rstrip("=")
_half = base64.urlsafe_b64encode(b'{"id":2,"email":"\\udcc2","password":"\\ud800"}').decode().rstrip("=")
ODD = {
    "a byte that is no UTF-8": ("POST", "/session/new", JSON, b'{"email":"ana.real@shop.test","password":"x\xc2"}'),
    "half a letter by name": ("POST", "/session/new", JSON, b'{"email":"\\udcc2","password":"a\\ud83d"}'),
    "in the name of a field": ("POST", "/echo", JSON, b'{"a\\udcc2":{"password\\ud800":["\\udfff"]}}'),
    "both kinds": ("POST", "/echo", JSON, b'{"say":"\xff\\ud800\xc2"}'),
    "in a form": ("POST", "/echo", FORM, b"password=%C2&say=\xc2&code=%ED%A0%80"),
    "in the address": ("GET", "/goods?q=%ED%A0%80%C2&%C2=1", {}, None),
    "in the path": ("GET", "/deliveries/%C2%ED%A0%80", {}, None),
    "in a token": ("GET", "/goods", {"authorization": f"Bearer eyJhbGciOiJub25lIn0.{_half}.x"}, None),
    "in the bytes of a token": ("POST", "/echo", {"authorization": f"Bearer eyJhbGciOiJub25lIn0.{_bytes}.x", **JSON}, b'{"say":"x"}'),
    "a digest beside it": ("GET", "/goods?id=correct-horse%8D%CA%C2", {}, None),
    "a name beside it": ("PATCH", "/walls/1", {"content-type": "text/plain"}, b"=\r\n\xdeana.real@shop.test\xcar"),
    "a line end in the address": ("GET", "/deliveries/%0A1?q=%0D%0A", {}, None),
    "a line end alone": ("DELETE", "/%0A", {}, None),
    "a method of WebDAV": ("PROPFIND", "/goods", {}, None),
    "a method that nobody knows": ("FOO", "/goods", {}, None),
    "signs at which some end a line": ("GET", "/goods?q=%E2%80%A8%C2%85%E2%80%A9", {"user-agent": "a\x85b".encode("latin-1")}, None),
    "in a cookie": ("GET", "/goods", {"cookie": "a=\xc2\xff".encode("latin-1")}, None),
    "in the name of the browser": ("POST", "/echo", {"user-agent": "Mozilla/5.0 Käfer".encode(), "referer": "http://shop.test/ü".encode("latin-1")}, b'{"say":"x"}'),
    "in a file": ("POST", "/photo", {"content-type": "multipart/form-data; boundary=b"}, b'--b\r\nContent-Disposition: form-data; name="f\xc2"; filename="\xc2.png"\r\n\r\n\xff\xc2\r\n--b--\r\n'),
    "in a picture and its caption": ("POST", "/photos", {"content-type": "multipart/form-data; boundary=b"},
                                     b'--b\r\nContent-Disposition: form-data; name="body"\r\n\r\nblue pot \xc2 of ana.real@shop.test\r\n--b\r\nContent-Disposition: form-data; name="image"; filename="a\xc2.png"\r\nContent-Type: image/png\r\n\r\n\x89PNG\xff\r\n--b--\r\n'),
    "no JSON at all": ("PUT", "/echo", JSON, b"\x80\x81{"),
    "somebody joins under half a letter": ("POST", "/members", JSON, b'{"full_name":"Noor \xc2Newcomer","email":"noor\xc2@mail.test","password":"a long one\xc2","street":"3 Unseen \\ud800Road"}'),
    "an address with half a letter": ("POST", "/deliveries", JSON, b'{"full_name":"Noor \xc2Newcomer","street":"3 Unseen Road \\udcc2","phone":"555-010-\xff"}'),
    "in a form that is accepted": ("POST", "/conf_mail.php", FORM, b"email=noor\xc2@mail.test&password=a long one\xc2&phone=555-010-\xff&full_name=Noor \xc2Newcomer"),
    "in a form in signs that is accepted": ("POST", "/conf_mail.php", FORM, b"email=noor%C2@mail.test&password=a+long+one%C2&phone=555-010-%FF&full_name=Noor+%C2Newcomer"),
    "in XML that is accepted": ("POST", "/conf_mail.php", {"content-type": "text/xml"}, b"<a><email>noor\xc2@mail.test</email><password>a long one\xc2</password><phone>555-010-\xff</phone></a>"),
    "in files that are accepted": ("POST", "/conf_mail.php", {"content-type": "multipart/form-data; boundary=b"},
                                   b'--b\r\nContent-Disposition: form-data; name="email"\r\n\r\nnoor\xc2@mail.test\r\n--b\r\nContent-Disposition: form-data; name="password"\r\n\r\na long one\xc2\r\n--b\r\nContent-Disposition: form-data; name="phone"; filename="a\xc2.png"\r\n\r\n\xff\xc2\r\n--b--\r\n'),
    "an injection": ("GET", "/goods?q=" + UNION.replace(" ", "%20") + "%C2", {}, None),
}


def _lines(proxy) -> list[dict]:
    return list(map(json.loads, lines_of(proxy.log.path))) if proxy.log.path.exists() else []


def _with_locks(folder, tmp_path):  # noqa: F811
    """As `python -m adf.protect lock` starts it: no copy, nobody is moved."""
    proxy = base.build(folder, tmp_path)
    proxy.meter = proxy.policy = proxy.twin = None
    proxy.score_before_forward = proxy.withhold_response = False
    with contextlib.closing(sqlite3.connect(folder / "source.sqlite")) as conn:
        plan = twin.read_plan(conn)
    save([Lock("GET", "/deliveries/*", "path", "2", "deliveries", "id", guest=True), Lock("POST", "/echo", "json", "say", "deliveries", "id", guest=True), Lock("GET", "/goods", "text", "id", "", "")], tmp_path / "locks.json")
    proxy.locks = Locks(str(tmp_path / "locks.json"), str(folder / "source.sqlite"), plan)
    return proxy


@pytest.fixture(params=["own view", "containment", "locks"])
def site(request, folder, tmp_path):  # noqa: F811
    proxy = request.getfixturevalue("shop") if request.param == "own view" else (_with_locks if request.param == "locks" else base.build)(folder, tmp_path)
    ask = proxy.transport.handle_async_request

    async def like_a_server(asked):
        """The pretend shop breaks on much of this. A server would say 500, and one in Node reads half a letter as "unreadable" and keeps what was sent."""
        proxy.transport.last = asked
        try:
            meant = asked
            if "json" in asked.headers.get("content-type", ""):
                with contextlib.suppress(ValueError):
                    text = json.dumps(nested.loads((await asked.aread()).decode("utf-8", "replace")))
                    meant = httpx.Request(asked.method, asked.url, headers=[(k, v) for k, v in asked.headers.raw if k.lower() != b"content-length"], content=text.encode())
            r = httpx.Response(200, content=b"<html></html>") if asked.url.path == "/conf_mail.php" else await ask(meant)
        except Exception:                       # noqa: BLE001
            r = httpx.Response(500, content=b"{}", headers={"content-type": "application/json"})
        more = [(b"x-shop", "Käse — 5 €".encode())] if "x-who" in asked.headers else []
        return httpx.Response(r.status_code, headers=[*r.headers.raw, *more], content=await r.aread(), request=asked)
    proxy.transport.handle_async_request = like_a_server
    return proxy


@pytest.mark.parametrize("what", ODD)
def test_an_odd_request_is_answered_and_stands_in_the_log(site, what):
    method, where, headers, body = ODD[what]
    c = site.visitor()
    c.get("/goods")
    before = len(_lines(site))
    r = c.request(method, where, headers=headers, content=body)
    now = _lines(site)
    assert len(now) == before + 1 and now[-1]["request"]["method"] == method
    assert "stumbled" not in (now[-1]["run"]["notes"] or "") and r.text != "Internal Server Error", now[-1]["run"]["notes"]


_PIECES = [b"\xc2", b"\xff", b"\xed\xa0\x80", b"\x00", b"%00", b"%0A", b"%C2", b"%ED%A0%80", b"\\ud800", b"\\udcc2", b"'", b'"', b"\\", b"{", b"[", b"]", b"}", b"%", b"&", b"=", b";", b"\r\n", b"1e999", b"NaN", b"9" * 23,
           b"ana.real@shop.test", b"correct-horse", "Käfer €".encode(), "Käfer".encode("latin-1"), b"null", UNION.encode(), b"\xef\xbb\xbf", b"a" * 3000]
_KINDS = [b"application/json", b"application/x-www-form-urlencoded", b"multipart/form-data; boundary=b", b"text/plain", b"application/json; charset=latin-1", b"application/json; charset=\xc2", b""]


def _odd(dice: random.Random, most: int = 6) -> bytes:
    return b"".join(dice.choice(_PIECES) if dice.random() < 0.6 else bytes([dice.randrange(256)]) for _ in range(dice.randrange(1, most)))


def _odd_json(dice: random.Random, depth: int = 0) -> bytes:
    text = lambda: b'"' + _odd(dice, 3).replace(b'"', b"").replace(b"\n", b"") + b'"'
    what = dice.randrange(6) if depth else 5
    if what < 2:
        return text()
    if what < 4 or depth > 3:
        return dice.choice([b"1", b"-1.5", b"null", b"9" * 23])
    if what == 4:
        return b"[" + b",".join(_odd_json(dice, depth + 1) for _ in range(dice.randrange(3))) + b"]"
    return b"{" + b",".join(dice.choice([b'"email"', b'"password"', b'"say"', b'"phone"', text()]) + b":" + _odd_json(dice, depth + 1) for _ in range(dice.randrange(4))) + b"}"


@pytest.mark.parametrize("seed", [1, 2])
def test_nothing_is_lost_among_hundreds_that_nobody_thought_of(site, seed):
    """Many of the cases above were found so. On 2027-01-01 it was 9,000 of them, in each of the three ways to run it."""
    dice, app, wrong = random.Random(seed), site.visitor().app, []
    clean = lambda raw: raw.translate(None, b"\r\n\x00")
    quoted = lambda raw: urllib.parse.quote_from_bytes(raw, safe="%")

    async def ask() -> int:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://shop.test") as c:
            for n in range(150):
                method = dice.choice(["GET", "GET", "POST", "PUT", "DELETE", "PATCH", "PROPFIND"])
                where = dice.choice(["/goods", "/session/new", "/echo", "/deliveries/1", "/members", "/reviews", "/photo", "/orders/1", "/walls/1"])
                where += "/" + quoted(_odd(dice, 3)) if dice.random() < 0.2 else ""
                where += f"?{dice.choice(['q', 'id', quoted(_odd(dice, 2))])}={quoted(_odd(dice))}" if dice.random() < 0.6 else ""
                headers = [(b"user-agent", b"Mozilla/5.0 " + (clean(_odd(dice, 2)) if dice.random() < 0.1 else b""))]
                headers += [(b"cookie", b"a=" + clean(_odd(dice, 3)))] if dice.random() < 0.2 else []
                headers += [(b"authorization", b"Bearer eyJhbGciOiJub25lIn0." + base64.urlsafe_b64encode(_odd_json(dice)).rstrip(b"=") + b".x")] if dice.random() < 0.15 else []
                kind, body = dice.choice(_KINDS), None
                if method != "GET":
                    headers.append((b"content-type", kind))
                    body = _odd_json(dice) if b"json" in kind else _odd(dice, 8)
                    if b"multipart" in kind:
                        body = b'--b\r\nContent-Disposition: form-data; name="' + _odd(dice, 2) + b'"; filename="' + _odd(dice, 2) + b'"\r\n\r\n' + body + b"\r\n--b--\r\n"
                await c.request(method, where, headers=headers, content=body)
                last = _lines(site)
                if len(last) != n + 1 or "stumbled" in (last[-1]["run"]["notes"] or ""):
                    wrong.append((method, where, headers, body))
                    return
    asyncio.run(ask())
    assert not wrong


def test_a_header_with_other_letters_goes_through_as_it_was(site):
    async def asks() -> httpx.Response:         # the test client of Starlette knows ASCII only
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=site.visitor().app), base_url="http://shop.test") as c:
            return await c.get("/goods", headers=[(b"cookie", "name=Käfer; x=ü".encode()), (b"x-who", b"\xe4")])
    r = asyncio.run(asks())
    assert r.status_code == 200 and dict(r.headers.raw)[b"x-shop"] == "Käse — 5 €".encode()
    sent = {k.lower(): v for k, v in site.transport.last.headers.raw}
    assert "name=Käfer; x=ü".encode() in sent[b"cookie"] and sent[b"x-who"] == b"\xe4"


def test_if_the_proxy_breaks_the_request_is_written_down_and_the_answer_stays_inside(site, monkeypatch):
    c = site.visitor()
    c.get("/goods")
    before = len(_lines(site))
    part = "_build_response"
    monkeypatch.setattr(site, part, lambda *_a: (_ for _ in ()).throw(RuntimeError("something new")))
    r = c.post("/echo", json={"say": "a secret of the application"})
    said = _lines(site)
    assert r.status_code == 500 and r.text == "Internal Server Error" and len(said) == before + 1
    assert said[-1]["run"]["notes"].startswith("the proxy stumbled: RuntimeError") and said[-1]["request"]["path"] == "/echo" and said[-1]["response"]["status"] == 200, "what the site had answered"
    assert said[-1]["session"]["session_id"] == said[0]["session"]["session_id"], "and it is the same visitor"


def test_if_its_body_cannot_be_written_the_request_is_all_the_same(site, monkeypatch):
    c, write = site.visitor(), site._to_record

    def only_without_a_body(request, body, *rest, **how):
        if body:
            raise UnicodeEncodeError("utf-8", "\udcc2", 0, 1, "no")
        return write(request, body, *rest, **how)
    monkeypatch.setattr(site, "_to_record", only_without_a_body)
    c.post("/echo", json={"say": "x"})
    last = _lines(site)[-1]
    assert last["request"]["path"] == "/echo" and "its body cannot be written down" in last["run"]["notes"]


def test_the_log_can_be_read_whatever_was_typed(tmp_path):
    """Python ends a line at U+2028 if it is asked for lines, and then neither `judge` nor `breach` could read the day."""
    store = LogStore(tmp_path / "proxy.jsonl")
    for typed in ("a\u2028b", "a\x85b", "a\udcc2b", "a\nb"):
        r = Record(ts="2027-01-01T00:00:00+00:00")
        r.request.path, r.request.query_params = f"/{typed}", {typed: [typed]}
        r.request.body = typed
        store.append(r)
    assert [s.path for s in from_log([store.path], everybody=True)] == ["/a\u2028b", "/a\x85b", "/a\ufffdb", "/a\nb"]
    assert store.verify()[0] and len(list(store.read())) == 4


def test_half_letters_are_read_as_applications_store_them():
    assert nested.loads('{"a\\ud800": ["x\\udcc2", "\\ud83d\\ude00", 1, null]}') == {"a\ufffd": ["x\ufffd", "\U0001f600", 1, None]}
    assert nested.loads(b'{"a": "\xed\xa0\x80"}') == {"a": "\ufffd"} and nested.loads('{"a": "\u00ed"}'.encode()) == {"a": "\u00ed"}
    assert nested.loads(b'{"a": "\\\\ud800"}') == {"a": "\\ud800"}, "a backslash and some letters"
    assert nested.whole("a\udcc2") == "a\ufffd" and nested.whole("asha") == "asha"
