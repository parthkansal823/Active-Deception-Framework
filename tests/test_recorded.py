"""Recorded visitors, read out to the detectors and asked again (tools/recorded_eval.py). No recording of others is needed for this."""

import json
import multiprocessing
import sys

import httpx
import pytest

from adf.protect.site import free_ports
from tools import recorded_eval as R
from tools.pcap_http import Exchange

BROWSER = [("Host", "shop"), ("User-Agent", "Mozilla/5.0"), ("Accept-Language", "en")]


def _x(method, path, body=b"", status=200, answer="", headers=BROWSER, kind="application/json"):
    return Exchange(1.0, method, path, [*headers, *([("Content-Type", kind)] if body else [])], body, ("10.0.0.1", 1), ("10.0.0.2", 3000), status, [], answer.encode())


def _jwt(n):
    return f"eyJhbGciOi{n}.eyJkYXRhIjp7{n}.c2ln{n}"


def test_what_the_shop_gave_out_then_is_replaced_by_what_it_gives_now():
    g = R.Given()
    g.learn(_x("POST", "/rest/user/login", answer=json.dumps({"authentication": {"token": _jwt(1), "bid": 6}})), json.dumps({"authentication": {"token": _jwt(2), "bid": 9}}))
    g.learn(_x("POST", "/api/Users/", answer=json.dumps({"data": {"id": 22}})), json.dumps({"data": {"id": 25}}))
    g.learn(_x("GET", "/rest/captcha/", answer=json.dumps({"captchaId": 0, "captcha": "5+9", "answer": "14"})), json.dumps({"captchaId": 3, "captcha": "1+1", "answer": "2"}))
    assert g.path("/rest/basket/6") == "/rest/basket/9" and g.path("/rest/basket/6/checkout") == "/rest/basket/9/checkout"
    assert g.path("/rest/basket/1") == "/rest/basket/1", "the basket of somebody else stays that of somebody else"
    assert g.path("/api/Products/6?x=6") == "/api/Products/6?x=6", "a number that was given for something else"
    assert json.loads(g.body(b'{"ProductId":6,"BasketId":"6","UserId":22}', "application/json")) == {"ProductId": 6, "BasketId": "9", "UserId": 25}
    assert json.loads(g.body(b'{"captchaId":0,"captcha":"14"}', "application/json")) == {"captchaId": 3, "captcha": "2"}
    assert json.loads(g.body(b'{"captchaId":0,"captcha":"99"}', "application/json"))["captcha"] == "99", "a wrong sum stays wrong"
    assert g.say(f"Bearer {_jwt(1)}") == f"Bearer {_jwt(2)}" and g.body(b"\xff\x00", "image/png") == b"\xff\x00" and g.body(b"{'broken", "application/json") == b"{'broken"


def _again(shop, browser=True):
    v = R.Again("http://proxy", "http://plain", "http://shop", {"jim@juice-sh.op": "Users.email", "bender@juice-sh.op": "Users.email"}, {}, set(), browser=browser)
    v.http, v.plain = (httpx.Client(base_url=f"http://{who}", transport=httpx.MockTransport(lambda r, who=who: shop(who, r))) for who in ("proxy", "plain"))
    return v


def test_the_same_bytes_are_sent_and_only_a_browser_brings_the_cookie_back():
    seen = []

    def shop(who, r):
        seen.append((who, r.extensions["target"], r.headers.get("cookie"), r.headers.get("if-none-match")))
        return httpx.Response(200, json={"n": 1}, headers={"set-cookie": "adf_sid=abc; Path=/"} if who == "proxy" else {})
    asked = [_x("GET", "/a/../..//etc/passwd%00?q='", headers=[*BROWSER, ("Cookie", "language=en"), ("If-None-Match", "x")]), _x("GET", "/socket.io/?EIO=4"), _x("GET", "/b")]
    for browser in (True, False):
        seen.clear()
        v = _again(shop, browser)
        v.play(asked)
        ours = [c for w, _, c, _ in seen if w == "proxy"]
        assert [t for w, t, _, _ in seen if w == "proxy"] == [b"/a/../..//etc/passwd%00?q='", b"/b"] and all(e is None for *_, e in seen)
        assert ours == (["language=en", "adf_sid=abc"] if browser else ["language=en", None]) and [c for w, _, c, _ in seen if w == "plain"] == ["language=en", None]
        assert [s["same"] for s in v.seen] == [True, True]


def test_values_of_others_are_seen_unless_the_visitor_wrote_them():
    v = _again(lambda who, r: httpx.Response(200 if who == "proxy" else 500, json={"who": "jim@juice-sh.op bender@juice-sh.op"}))
    v.play([_x("GET", "/rest/x?q=jim%40juice-sh.op")])
    assert v.seen[0]["foreign"] == ["bender@juice-sh.op"] and not v.seen[0]["same"] and v.seen[0]["status"] == [200, 500]


def test_a_shop_that_does_not_answer_is_written_down_and_the_visit_goes_on():
    def shop(who, r):
        if b"slow" in r.extensions["target"]:
            raise httpx.ReadTimeout("", request=r)
        return httpx.Response(200)
    v = _again(shop)
    v.play([_x("GET", "/slow"), _x("GET", "/b")])
    assert [(s["error"], s["same"]) for s in v.seen] == [("ReadTimeout", False), ("", True)]


@pytest.fixture(scope="module")
def values():
    return R.Values({"jim@juice-sh.op": "Users.email", "bender@juice-sh.op": "Users.email", "stan@juice-sh.op": "Users.email"}, {"reviews": {"stan@juice-sh.op"}})


def test_what_a_visitor_had_been_given_when_he_was_moved(values):
    inject = "/rest/products/search?q=%27%29%29%20UNION%20SELECT%20email%2C2%2C3%20FROM%20Users--"
    asked = [_x("GET", "/rest/products/1/reviews", answer="stan@juice-sh.op"), _x("GET", "/rest/leak", answer="jim@juice-sh.op"), _x("GET", inject, answer="bender@juice-sh.op jim@juice-sh.op"),
             _x("GET", "/rest/more", answer="stan@juice-sh.op")]
    got = R.heard(asked, values)
    assert got["visitors"] == 1 and got["values"] == 3 and got["moved"]["wider"] == {"visitors": 1, "first_at_request": 3, "requests_from_then_on": 2, "values": {"before": 1, "with_it": 1, "after": 1}}
    other = R.heard(asked, values, alone=True)
    assert other["visitors"] == 4 and other["moved"]["wider"]["requests_from_then_on"] == 1 and other["moved"]["wider"]["values"] == {"before": 2, "with_it": 1, "after": 0}, "who keeps no cookie is somebody new"
    assert R.heard(asked[:2], values)["moved"]["wider"] == {"visitors": 0, "first_at_request": None, "requests_from_then_on": 0, "values": {"before": 1, "with_it": 0, "after": 0}}


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no fork")
def test_processes_that_work_side_by_side_do_not_take_each_others_ports():
    """Two arms of one run had started a shop on the same port, since both were copies of a process that had asked for ports before (2027-01-01)."""
    mine = free_ports(3)
    with multiprocessing.get_context("fork").Pool(4) as pool:
        theirs = pool.map(free_ports, [5] * 12, chunksize=1)
    every = [*mine, *(p for some in theirs for p in some), *free_ports(3)]
    assert len(set(every)) == len(every)
