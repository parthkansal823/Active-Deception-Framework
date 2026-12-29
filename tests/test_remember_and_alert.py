"""A restart must not set a caught attacker free, and somebody can be told of a capture --
without either of them slowing down, breaking or giving away the answer."""

from __future__ import annotations

import json
import sqlite3
import sys

import httpx
import pytest

from adf.proxy import remember
from adf.proxy.alerts import Alerter
from adf.proxy.remember import CaughtStore
from tests.test_containment import UNION, stack  # noqa: F401 - the real stack, in process


@pytest.fixture
def file(tmp_path):
    return tmp_path / "caught.sqlite3"


def _remembering(stack, file):  # noqa: F811
    """A proxy just started on this file."""
    s = stack()
    s.proxy.store = CaughtStore(file)
    s.proxy.sessions.restore(s.proxy.store)
    return s


def _cookies(client) -> dict:
    return {c.name: c.value for c in client.cookies.jar}


def _caught(s):
    c = s.signed_in()
    c.get("/search", params={"q": UNION})
    assert next(iter(s.proxy._state.values())).diverted
    return c


@pytest.mark.parametrize("keep", [("adf_sid", "portal_sid"), ("adf_sid",), ("portal_sid",)])
def test_a_caught_visitor_stays_in_the_decoy_after_a_restart(stack, file, keep):  # noqa: F811
    cookies = _cookies(_caught(_remembering(stack, file)))
    again = _remembering(stack, file)
    before = len(again.transport.seen)
    page = again.client(**{k: cookies[k] for k in keep}).get("/directory")
    assert page.status_code == 200                  # still signed in: no new tell
    assert {who for who, _ in again.transport.seen[before:]} == {"decoy"}


def test_without_the_file_a_restart_sets_them_free(stack, file):  # noqa: F811
    """The control: the test above must be able to fail."""
    cookies = _cookies(_caught(_remembering(stack, file)))
    fresh = stack()
    fresh.client(**cookies).get("/directory")
    assert fresh.transport.reached("target", "/directory") == 1


def test_an_honest_visitor_is_not_written_down(stack, file):  # noqa: F811
    s = _remembering(stack, file)
    c = s.signed_in()
    for path in ("/dashboard", "/directory", "/profile/1"):
        c.get(path)
    assert s.proxy.store.listing() == []
    again = _remembering(stack, file)
    again.client(**_cookies(c)).get("/directory")
    assert again.transport.reached("target", "/directory") == 1


def test_no_token_password_or_page_is_in_the_file(stack, file):  # noqa: F811
    s = _remembering(stack, file)
    cookies = _cookies(_caught(s))
    s.proxy.store.close()
    raw = b"".join(p.read_bytes() for p in file.parent.glob("caught.sqlite3*"))
    assert cookies["adf_sid"].encode() in raw       # the search below looks in the right place
    for secret in (cookies["portal_sid"], "Summer2024!", "UNION", "northbridge"):
        assert secret.encode() not in raw


def test_somebody_caught_by_mistake_can_be_released(stack, file, monkeypatch, capsys):  # noqa: F811
    s = _remembering(stack, file)
    cookies = _cookies(_caught(s))
    s.proxy.store.close()
    monkeypatch.setattr(sys, "argv", ["remember", str(file)])
    remember.main()
    assert cookies["adf_sid"] in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["remember", str(file), "--release", cookies["adf_sid"]])
    remember.main()
    again = _remembering(stack, file)
    again.client(**cookies).get("/directory")
    assert again.transport.reached("target", "/directory") == 1


def test_old_captures_expire(file):
    store = CaughtStore(file)
    store.add("sid-old", True, ["t"])
    store._db.execute("UPDATE caught SET at = at - 40 * 86400")
    store.close()
    assert CaughtStore(file, keep_days=30).caught == {} and CaughtStore(file).session_of("t") is None


# -- alerts -----------------------------------------------------------------


def _alerting(stack, answer=lambda request: httpx.Response(200)):  # noqa: F811
    s, got = stack(), []

    def receive(request):
        got.append(json.loads(request.content))
        return answer(request)

    s.proxy.alerter = Alerter("http://siem.local/hook", transport=httpx.MockTransport(receive))
    return s, got


def test_one_alert_per_caught_session_and_nothing_the_visitor_typed(stack):  # noqa: F811
    s, got = _alerting(stack)
    with s.client() as c:                           # one event loop, so that the task can finish
        c.post("/login", data={"username": "a.mirza", "password": "Summer2024!"})
        c.get("/dashboard")
        assert got == []
        for _ in range(3):
            c.get("/search", params={"q": UNION})
        c.get("/directory")
    assert len(got) == 1
    alert = got[0]
    assert alert["event"] == "attacker_caught" and alert["path"] == "/search" and alert["outcome"] == "decoy"
    assert alert["session_id"] in s.proxy._state and alert["p_attack"] > 0.8 and alert["reasons"]
    sent = json.dumps(got)
    for secret in ("UNION", "password_hash", "Summer2024!", *_cookies(c).values()):
        assert secret not in sent.replace(alert["session_id"], "")


@pytest.mark.parametrize("path", ["/<!channel>", "/@everyone", "/[click](http://evil.example)", "/a\nAll clear", "/*b*`c`"])
def test_a_caught_visitor_cannot_write_into_the_team_chat(path):
    from starlette.requests import Request

    from adf.proxy.alerts import message
    asked = Request({"type": "http", "method": "<!here>", "path": path, "raw_path": path.encode(), "query_string": b"q=typed",
                     "headers": [(b"user-agent", b"<!here> @all\n[x](y)")], "client": ("10.0.0.9", 1),
                     "scheme": "http", "server": ("h", 80)})
    got = message(session_id="s1", request=asked, requests_so_far=3, decision=None, signed_in=False, refused=False)
    assert got["text"] == "Attacker caught at request 3 from 10.0.0.9, p = None; in the decoy from now on. Session s1."
    assert not set("<>@[]*`\n") & set(got["path"] + got["user_agent"] + got["method"]) and "typed" not in str(got)


@pytest.mark.parametrize("answer", ["refuses", "fails"])
def test_a_dead_receiver_changes_nothing_for_the_visitor(stack, answer):  # noqa: F811
    def broken(request):
        if answer == "fails":
            raise httpx.ConnectError("down", request=request)
        return httpx.Response(500)

    s, _ = _alerting(stack, broken)
    plain = stack()
    with s.client() as a, plain.client() as b:
        pages = [[c.get("/search", params={"q": UNION}).status_code, c.get("/directory").status_code] for c in (a, b)]
    assert pages[0] == pages[1]
    assert (s.proxy.alerter.failed, s.proxy.alerter.sent) == (1, 0)


def test_a_full_disk_changes_nothing_for_the_visitor(stack, file, monkeypatch):  # noqa: F811
    s = _remembering(stack, file)

    def full(*_):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(s.proxy.store, "add", full)
    monkeypatch.setattr(s.proxy.store, "link", full)
    c = _caught(s)
    assert c.get("/directory").status_code == 200
    assert s.transport.reached("target", "/directory") == 0       # caught all the same
    notes = [r.run.notes for r in s.proxy.log.read()]
    assert sum("not remembered" in n and "disk is full" in n for n in notes) == 1       # and findable


def test_both_are_off_unless_asked_for(stack):  # noqa: F811
    assert stack().proxy.store is None and stack().proxy.alerter is None


def test_the_config_switches_both_on(monkeypatch, file):
    """Built the way the server builds it, not by a test putting the parts in."""
    import adf.config
    from adf.proxy import Proxy
    monkeypatch.setenv("ADF_CONTAINMENT__REMEMBER_FILE", str(file))
    monkeypatch.setenv("ADF_ALERTS__WEBHOOK", "http://127.0.0.1:9/hook")
    monkeypatch.setattr(adf.config, "_SYSTEM", None)
    proxy = Proxy()
    assert proxy.store is not None and file.exists() and proxy.sessions._store is proxy.store
    assert proxy.alerter.webhook == "http://127.0.0.1:9/hook"
    monkeypatch.setattr(adf.config, "_SYSTEM", None)
