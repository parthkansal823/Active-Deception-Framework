"""JSON nested so deeply that the proxy cannot follow it must not be a way past the detector."""

from __future__ import annotations

import base64
import json

import pytest

from adf import nested
from adf.proxy import proxy as P
from tests.test_containment import REAL_HASHES, UNION, stack  # noqa: F401

deep = lambda n, inside='"x"': "[" * n + inside + "]" * n


@pytest.mark.parametrize("text, is_deep", [
    (deep(nested.MOST), False), (deep(nested.MOST + 1), True), (deep(400), True), (deep(60_000), True), ("[" * 60_000, True), ("[]," * 5000, False),
    ("\ufeff \n" + deep(400), True), (json.dumps({"note": "[" * 5000}), False), (json.dumps({"note": 'a "quote" \\' + "{" * 5000}), False), ("q=" + "[" * 5000, False), ("", False),
    ('{"a":' * 300 + "1" + "}" * 300, True), ('["\\"", ' + deep(300) + "]", True)])
def test_what_is_too_deep(text, is_deep):
    assert nested.too_deep(text) is is_deep and nested.too_deep(text.encode()) is is_deep


@pytest.mark.parametrize("n", [150, 440, 900, 60_000])
def test_reading_it_is_like_reading_something_that_is_not_json(n):
    with pytest.raises(ValueError):
        nested.loads(deep(n))
    assert nested.loads(deep(50)) == json.loads(deep(50))


@pytest.mark.parametrize("header", ["   ", "Bearer", "Bearer a.b", "Bearer a.!.c", "Bearer a.é.c",
                                    *(f"Bearer a.{base64.urlsafe_b64encode(deep(n).encode()).decode()}.c" for n in (440, 5000))])
def test_no_token_can_make_the_log_fail(header):
    assert P._claims(header) == ""


@pytest.mark.parametrize("n", [120, 300, 440, 500, 900, 5000])
def test_such_a_request_is_refused_before_the_application_sees_it(stack, n):
    s = stack()
    c, asked = s.signed_in(), None
    asked = len(s.transport.seen)
    r = c.post("/search", content='{"q": "%s", "x": %s}' % (UNION, deep(n)), headers={"content-type": "application/json"})
    assert r.status_code == 400 and len(s.transport.seen) == asked
    assert c.get("/directory").status_code == 200, "the visitor is not moved for it"
    s.proxy.log.close() if hasattr(s.proxy.log, "close") else None


def _broken(*_, **__):
    raise RecursionError("whatever it was")


def test_an_answer_that_could_not_be_judged_is_not_shown(stack, monkeypatch):
    """Whoever finds a way to make the detector stumble would be served by the real application without being looked at."""
    s = stack(before=False)
    s.proxy.closed = True
    c = s.signed_in()
    monkeypatch.setattr(s.proxy, "_score_and_decide", _broken)
    r = c.get("/search", params={"q": UNION})
    assert r.status_code == 503 and not any(h in r.text for h in REAL_HASHES)
    s.proxy.closed = False
    assert any(h in c.get("/search", params={"q": UNION}).text for h in REAL_HASHES), "semester 7: fails open"
