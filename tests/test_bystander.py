"""What a review found open although containment was on (docs/PENTEST_REPORT.md): people who pay for what somebody else did, limits nobody kept, and signs of the decoy."""

from __future__ import annotations

import json

import pytest

from adf.protect.breach import caught, from_log
from adf.proxy import bystander
from adf.proxy.containment import ALL_ON, HARDENED
from tests.test_containment import BROWSER, UNION, _hashes, stack  # noqa: F401 (the fixture)

LINK = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"}


def _hard(s):
    p = s.proxy
    p.closed = p.forgives_links = True
    p.kept_cookie, p.most_baits, p.idle = "portal_sid", 3, 1800.0
    return s


def _log(s) -> list[dict]:
    return [json.loads(line) for line in s.proxy.log.path.read_text(encoding="utf-8").splitlines()]


def test_all_of_it_is_off_unless_it_is_asked_for(stack):
    p = stack().proxy
    assert not (p.forgives_links or p.kept_cookie or p.most_baits or p.idle) and p.sessions.cookie_name == "adf_sid"
    assert ALL_ON.items() <= HARDENED.items() and len(HARDENED) == len(ALL_ON) + 5


def test_a_prepared_link_shows_nothing_real_and_moves_nobody(stack):
    s = _hard(stack())
    c = s.signed_in()
    mine = c.cookies.get("portal_sid")
    s.transport.seen.clear()
    assert not _hashes(c.get("/search", params={"q": UNION}, headers=LINK).text) & _hashes(s.client().get("/").text)
    assert [w for w, _ in s.transport.seen if w == "target"] == ["target"], "the page of the comparison, and not the injection"
    c.get("/dashboard")
    assert s.transport.seen[-1] == ("target", "/dashboard") and c.cookies.get("portal_sid") == mine
    last = _log(s)
    assert last[-1]["session"]["in_decoy"] is False
    assert not any(n > 1 for n in caught([s.proxy.log.path]).values()), "one answer came from the decoy, and they were not moved"
    assert from_log([s.proxy.log.path], everybody=True)[-1].path == "/dashboard"


def test_who_types_it_themselves_is_moved(stack):
    s = _hard(stack())
    c = s.signed_in()
    c.get("/search", params={"q": UNION}, headers={"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate"})
    c.get("/dashboard")
    assert s.transport.seen[-1][0] == "decoy"


def test_whoever_forges_the_header_gets_nothing_real_and_is_forgiven_a_few_times_only(stack):
    s = _hard(stack())
    c = s.signed_in()
    s.transport.seen.clear()
    for _ in range(bystander.FORGIVEN + 1):
        c.get("/search", params={"q": UNION}, headers=LINK)
    c.get("/dashboard")
    assert {w for w, _ in s.transport.seen} == {"decoy"}


def test_a_harmless_link_counts_like_any_page(stack):
    s = _hard(stack())
    c = s.signed_in()
    (state,) = s.proxy._state.values()
    before = state.request_index
    assert c.get("/dashboard", headers=LINK).status_code == 200
    assert s.transport.seen[-1][0] == "target" and state.request_index == before + 1 and state.forgiven == 0


def test_the_applications_cookie_stays_what_it_was(stack):
    for hard in (False, True):
        s = stack()
        c = (_hard(s) if hard else s).signed_in()
        mine = c.cookies.get("portal_sid")
        for path in ("/search", "/records/40", "/dashboard"):
            r = c.get(path, params={"q": UNION} if path == "/search" else None)
        assert s.transport.seen[-1][0] == "decoy" and r.status_code == 200
        assert (c.cookies.get("portal_sid") == mine) is hard


def test_two_people_with_one_browser(stack):
    """The fallback judges them together. It must not show one what the other has seen."""
    s = _hard(stack())
    s.proxy.sessions.fingerprint_fallback = True
    a = s.signed_in()
    page = a.get("/dashboard").text
    a.get("/search", params={"q": UNION})
    a.get("/dashboard")
    b = s.client()
    seen = b.get("/dashboard", follow_redirects=False)
    assert "a.mirza" in page and "a.mirza" not in seen.text and seen.status_code == 303
    assert b.cookies.get("adf_sid") not in (None, a.cookies.get("adf_sid"))
    b.post("/login", data={"username": "a.mirza", "password": "wrong"})
    assert s.transport.seen[-1][0] == "target", "from the second request on they are themselves"


def test_a_tool_that_refuses_cookies_is_still_one_session(stack):
    s = _hard(stack())
    s.proxy.sessions.fingerprint_fallback = True
    for _ in range(3):
        s.client().get("/search", params={"q": UNION}, follow_redirects=False)      # after a redirect the client would bring the cookie
    assert len(s.proxy._state) == 1 and next(iter(s.proxy._state.values())).request_index == 3


@pytest.mark.parametrize("hard", [False, True])
def test_the_number_of_baits(stack, hard):
    s = stack()
    c = (_hard(s) if hard else s).signed_in()
    for n in range(16):
        c.get(("/dashboard", "/search?q=holiday", "/profile/1", "/directory")[n % 4])
    shown = sum(bool(r["bait"]["injected"]) for r in _log(s))
    assert shown <= 3 if hard else shown > 3
    assert not any(r["session"]["in_decoy"] for r in _log(s)), "without another bait to show, nobody honest is moved instead"


def test_a_pause_starts_a_new_session_and_washes_nobody_clean(stack):
    s = _hard(stack())
    honest, attacker = s.signed_in(), s.signed_in()
    attacker.get("/search", params={"q": UNION})
    first = {c: c.cookies.get("adf_sid") for c in (honest, attacker)}
    for state in s.proxy._state.values():
        state.last_seen -= 2000
    s.transport.seen.clear()
    assert honest.get("/dashboard").status_code == 200 and honest.cookies.get("adf_sid") != first[honest]
    assert attacker.get("/dashboard").status_code == 200 and attacker.cookies.get("adf_sid") == first[attacker]
    assert [w for w, _ in s.transport.seen] == ["target", "decoy"]
    assert first[honest] not in s.proxy._state, "or the memory only grows"
