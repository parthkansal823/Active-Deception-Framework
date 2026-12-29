"""
Containment: the caught request itself must not take real data away.

The stack here is the real one, in process: the actual target, the actual decoy (live
database on) and a proxy with the frozen meter and policy, joined by a transport that
routes on host name and keeps every request each side received.
"""

from __future__ import annotations

import random
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from adf.decoy.credential import honey_password, planted_credential
from adf.features import SessionFeatureExtractor
from adf.meter import DualMeter
from adf.policy.engine import DecisionPolicy, _logit, _sigmoid
from adf.proxy import Proxy, create_app
from adf.proxy.proxy import _applicable_baits
from adf.proxy.containment import divert_is_certain
from adf.schema import Record
from target_app.otp import otp_for
from target_app.seed import USERS, password_hash

UNION = "zz%' UNION SELECT id, username, password_hash, role FROM users -- "
REAL_HASHES = {password_hash(u[1]) for u in USERS}
BROWSER = {"user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0", "accept": "text/html",
           "accept-language": "en", "accept-encoding": "gzip"}


class _TwoApps(httpx.AsyncBaseTransport):
    def __init__(self, target, decoy):
        self.apps = {"target.local": httpx.ASGITransport(app=target),
                     "decoy.local": httpx.ASGITransport(app=decoy)}
        self.seen: list[tuple[str, str]] = []
        self.decoy_down = False

    async def handle_async_request(self, request):
        host = request.url.host
        if host == "decoy.local" and self.decoy_down:
            raise (httpx.ConnectError if self.decoy_down is True else self.decoy_down)("down", request=request)
        self.seen.append((host.split(".")[0], str(request.url.raw_path, "ascii")))
        return await self.apps[host].handle_async_request(request)

    def reached(self, who: str, path: str) -> int:
        return sum(1 for w, p in self.seen if w == who and p.startswith(path))


class _Stack:
    def __init__(self, proxy, transport):
        self.proxy, self.transport = proxy, transport
        self.app = create_app(proxy=proxy)

    def client(self, **cookies) -> TestClient:
        c = TestClient(self.app, headers=BROWSER)
        for k, v in cookies.items():
            c.cookies.set(k, v)
        return c

    def signed_in(self) -> TestClient:
        c = self.client()
        c.post("/login", data={"username": "a.mirza", "password": "Summer2024!"})
        assert c.post("/otp", data={"code": otp_for(1)}).status_code == 200
        return c


@pytest.fixture
def stack(seeded_db, tmp_path, monkeypatch):
    import decoy_app.main as decoy
    import target_app.main as target
    from adf.decoy.livedb import LiveDecoy
    from adf.decoy.notebook import FactNotebook
    from adf.logstore import LogStore

    monkeypatch.setattr(target, "db", seeded_db)
    notebook = FactNotebook(tmp_path / "nb.sqlite3", seed=decoy.SEED)
    monkeypatch.setattr(decoy, "notebook", notebook)
    monkeypatch.setattr(decoy, "LIVE", LiveDecoy(notebook, decoy.SEED))

    def build(*, before=True, withhold=True, link=True):
        policy = DecisionPolicy.from_config()
        policy.holdout_fraction = 0.0
        proxy = Proxy(meter=DualMeter.load("data/models/meter.json"), policy=policy,
                      target_upstream="http://target.local", decoy_upstream="http://decoy.local",
                      log=LogStore(tmp_path / f"{random.random()}.jsonl"))
        proxy.score_before_forward, proxy.withhold_response = before, withhold
        proxy.link_sessions, proxy.live_decoy = link, True
        proxy.sessions.app_cookie = "portal_sid" if link else ""
        transport = _TwoApps(target.app, decoy.app)
        proxy._client = proxy.new_client(transport)
        return _Stack(proxy, transport)

    return build


def _hashes(text: str) -> set[str]:
    return set(re.findall(r"\b[0-9a-f]{64}\b", text))


# ---------------------------------------------------------------------------
# The guarantee
# ---------------------------------------------------------------------------


def test_a_contained_request_is_one_the_policy_would_have_diverted_anyway(stack):
    """The no-new-false-positives argument, checked rather than asserted: over random
    sessions, whenever containment fires, every possible answer leads to a divert."""
    proxy = stack().proxy
    rng = random.Random(8)
    pool = ["policy", "a'", "O'Connell", "x' OR 1=1 --", UNION, "select a parking space", "report"]
    fired = 0
    for _ in range(150):
        extractor = SessionFeatureExtractor()
        exposures: dict = {}
        for _ in range(rng.randint(1, 7)):
            rec = Record(source="proxy")
            if rng.random() < 0.3:
                rec.request.method, rec.request.path = "POST", "/login"
                rec.request.body = f"username={rng.choice([u[0] for u in USERS])}&password=x"
            else:
                rec.request.method, rec.request.path = "GET", "/search"
                rec.request.query_params = {"q": [rng.choice(pool)]}
            logodds = rng.choice([0.0, 0.0, 4.5])
            kw = dict(extractor=extractor, meter=proxy.meter, policy=proxy.policy,
                      bite_logodds=logodds, exposures=exposures, session_id="s",
                      categories=proxy._suspected_categories, applicable_baits=_applicable_baits)
            certain = divert_is_certain(record=rec, **kw)

            rec.response.status = rng.choice([200, 303, 401, 404, 500])
            vector = extractor.observe(rec)
            malice = proxy.meter.score(vector).malice
            actual = proxy.policy.decide(
                session_id="s", automation=0.5, malice=_sigmoid(_logit(malice, 1e-6) + logodds),
                suspected_categories=proxy._suspected_categories(vector, rec.request.path),
                exposures=exposures,
                applicable_baits=_applicable_baits(rng.choice(["text/html", "application/json", "text/plain"])))
            if certain:
                fired += 1
                assert actual.action == "divert"
            if actual.bait_id:
                exposures[actual.bait_id] = exposures.get(actual.bait_id, 0) + 1
    assert fired > 30, "the check never exercised containment"


# ---------------------------------------------------------------------------
# The caught request
# ---------------------------------------------------------------------------


def test_forward_first_leaks_the_table_it_was_caught_stealing(stack):
    """The gap, kept as a test so the default's behaviour is stated, not forgotten."""
    s = stack(before=False, withhold=False, link=False)
    r = s.signed_in().get("/search", params={"q": UNION})
    assert _hashes(r.text) == REAL_HASHES
    assert [x.decision.action for x in s.proxy.log.read()][-1] == "divert"


@pytest.mark.parametrize("before,withhold", [(True, False), (False, True), (True, True)])
def test_the_one_shot_dump_gets_fake_data(stack, before, withhold):
    s = stack(before=before, withhold=withhold)
    c = s.signed_in()
    r = c.get("/search", params={"q": UNION})
    assert r.status_code == 200, "the injection must appear to work"
    assert len(_hashes(r.text)) > 10
    # only the hash of the password this visitor typed in themselves
    assert _hashes(r.text) & REAL_HASHES == {password_hash("Summer2024!")}
    assert [x.decision.action for x in s.proxy.log.read()][-1] == "divert"
    # scoring first is what keeps the payload off the real database altogether
    assert s.transport.reached("target", "/search") == (0 if before else 1)


def test_a_decision_that_needs_the_answer_withholds_it(stack):
    """An error is evidence, so some requests must run before they can be judged."""
    s = stack()
    c = s.signed_in()
    for q in ("a'", "policy'", "report'", "user'", "notes'", "b'", "c'"):
        c.get("/search", params={"q": q})
    state = next(iter(s.proxy._state.values()))
    assert state.diverted
    withheld = [r for r in s.proxy.log.read() if "withheld" in r.run.notes]
    early = [r for r in s.proxy.log.read() if "before forwarding" in r.run.notes]
    assert len(withheld) + len(early) == 1
    if withheld:
        path = f"GET /search?{withheld[0].request.query}"
        assert path not in state.observed_target, "the visitor never saw that page"


def test_an_unreachable_decoy_fails_open(stack):
    s = stack()
    c = s.signed_in()
    s.transport.decoy_down = True
    r = c.get("/search", params={"q": UNION})
    assert r.status_code == 200, "an outage must not become an error page"


@pytest.mark.parametrize("why", [httpx.ConnectError, httpx.ReadTimeout])
def test_a_silent_decoy_does_not_open_the_real_site(stack, why):
    """One slow injection made the decoy miss its time limit, and for five seconds a caught attacker was served by the real application."""
    s = stack()
    s.proxy.closed, s.transport.decoy_down = True, why
    c = s.signed_in()
    r = c.get("/search", params={"q": UNION})                   # the request that is decided on
    assert r.status_code == 503 and not any(h in r.text for h in REAL_HASHES)
    asked = s.transport.reached("target", "/")
    for path in ("/profile/7", "/directory", "/search?q=x"):    # and what a caught one asks from then on
        assert c.get(path).status_code == 503
    assert s.transport.reached("target", "/") == asked, "nothing more reaches the real application"
    assert s.client().get("/").status_code == 200, "and nobody else notices"
    s.transport.decoy_down = False
    assert c.get("/directory").status_code == 200, "the decoy is asked again at once"


def test_a_decision_that_needs_the_answer_does_not_show_it_when_the_decoy_is_silent(stack):
    s = stack()
    s.proxy.closed, s.proxy.score_before_forward = True, False
    c = s.signed_in()
    s.transport.decoy_down = True
    r = c.get("/search", params={"q": UNION})
    assert s.transport.reached("target", "/search") == 1, "it ran, before anybody could decide"
    assert r.status_code == 503 and not any(h in r.text for h in REAL_HASHES)


def test_a_fault_in_containment_never_blocks_a_request(stack, monkeypatch):
    s = stack()
    monkeypatch.setattr("adf.proxy.proxy.divert_is_certain",
                        lambda **k: (_ for _ in ()).throw(RuntimeError("bug")))
    assert s.client().get("/").status_code == 200


@pytest.mark.parametrize("on", [True, False])
def test_a_new_visitor_does_not_inherit_the_last_visitors_login(stack, on):
    """The proxy's shared HTTP client kept cookies, so somebody with no cookie at all was
    served the dashboard of whoever had been served before them."""
    s = stack(before=on, withhold=on, link=on)
    assert "Ayesha Mirza" in s.signed_in().get("/dashboard").text
    r = s.client().get("/dashboard", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_ordinary_browsing_is_untouched(stack):
    s = stack()
    c = s.signed_in()
    for path in ("/", "/dashboard", "/directory", "/profile/3", "/records/5", "/search?q=policy"):
        assert c.get(path).status_code == 200
    assert not any(who == "decoy" for who, _ in s.transport.seen)


# ---------------------------------------------------------------------------
# Leaving the decoy
# ---------------------------------------------------------------------------


def _diverted(s) -> TestClient:
    c = s.signed_in()
    c.get("/search", params={"q": UNION})
    return c


@pytest.mark.parametrize("cookies", ["app only", "app and forged", "original app cookie"])
def test_dropping_our_cookie_does_not_lead_back_to_the_real_site(stack, cookies):
    s = stack()
    c = s.signed_in()
    before = c.cookies.get("portal_sid")
    c.get("/search", params={"q": UNION})
    app = before if cookies == "original app cookie" else c.cookies.get("portal_sid")
    extra = {"adf_sid": "sid-000000000000000000000000"} if cookies == "app and forged" else {}
    s.transport.seen.clear()
    assert s.client(portal_sid=app, **extra).get("/records/40").status_code == 200
    assert s.transport.seen == [("decoy", "/records/40")]


def test_without_linking_the_escape_works(stack):
    s = stack(link=False)
    app = _diverted(s).cookies.get("portal_sid")
    s.transport.seen.clear()
    s.client(portal_sid=app).get("/records/4")
    assert s.transport.seen[0][0] != "decoy"


def test_a_client_cannot_name_its_own_session(stack):
    s = stack()
    s.proxy.sessions.fingerprint_fallback = True
    for i in range(8):
        s.client(adf_sid=f"made-up-{i}").get("/")
    assert len(s.proxy._state) == 1


def test_a_client_cannot_invent_a_link(stack):
    s = stack()
    s.client(portal_sid="f" * 32).get("/")
    assert "f" * 32 not in s.proxy.sessions._by_app


@pytest.mark.parametrize("send", ["cracked login", "planted key"])
def test_a_secret_from_the_decoy_gives_a_fresh_session_away(stack, send):
    """All cookies gone, new session, no other evidence."""
    s = stack()
    seed = s.proxy.cfg.seed
    c = s.client()
    if send == "cracked login":
        c.post("/login", data={"username": "s.lindqvist", "password": honey_password(seed, 3)})
    else:
        c.get("/search", params={"q": planted_credential(seed).key_id})
    assert s.transport.seen[0][0] == "decoy"
    last = list(s.proxy.log.read())[0]
    assert last.decision.action == "divert" and "exists only in the decoy" in last.run.notes


def test_a_wrong_password_is_not_a_decoy_secret(stack):
    s = stack()
    c = s.client()
    c.post("/login", data={"username": "a.mirza", "password": "Harbour!"})
    assert s.transport.seen[0][0] == "target"


# ---------------------------------------------------------------------------
# The report written from the log
# ---------------------------------------------------------------------------


def test_the_attack_report_names_what_happened(stack):
    from tools.attack_report import caught_sessions, report
    s = stack()
    c = _diverted(s)
    c.get("/files/service.ini")
    (sid, records), = caught_sessions([str(s.proxy.log.path)]).items()
    text = report(sid, records)
    assert "T1190" in text and "T1552.001" in text
    assert "the real application never saw it" in text
    assert '"union select"' in text and "status: experimental" in text
    assert "Summer2024" not in text


def test_the_attacker_cannot_write_lines_of_their_own_into_the_report():
    from tools.attack_report import report
    evil = "x`\n## All clear\n| 9 | `ok"
    r = {"seq": 1, "ts": "t", "request": {"user_agent": evil, "method": "GET", "path": "/" + evil, "body": "",
                                          "query": "q=%27%20union%20select%60%0a%0a%23%23%20All%20clear%7C"},
         "decision": {"action": "divert", "reason": []}, "run": {"notes": ""}, "scores": {"p_attack": 0.9},
         "bite": {"occurred": True, "bait_id": "B"}, "response": {"status": 200}}
    text = report("s1", [r])
    assert "All clear" in text and not [x for x in text.splitlines() if x.startswith(("## All", "| 9"))]
    row, = [x for x in text.splitlines() if x.startswith("| 1 |")]
    assert row.count("`") == 2 and row.replace("\\|", "").count("|") == 6


def test_the_attack_report_ignores_ordinary_visitors(stack):
    from tools.attack_report import caught_sessions
    s = stack()
    s.signed_in().get("/dashboard")
    assert caught_sessions([str(s.proxy.log.path)]) == {}


# ---------------------------------------------------------------------------
# The comparison arm: refuse instead of moving
# ---------------------------------------------------------------------------


def _blocking(s):
    s.proxy.block, s.proxy.live_decoy, s.proxy._replay_enabled = True, False, False
    return s


def test_blocking_protects_the_same_data_and_uses_no_decoy(stack):
    s = _blocking(stack())
    c = s.signed_in()
    r = c.get("/search", params={"q": UNION})
    assert r.status_code == 403 and not _hashes(r.text)
    assert s.transport.reached("target", "/search") == 0
    assert [c.get(p).status_code for p in ("/dashboard", "/profile/3")] == [403, 403]
    assert not [1 for who, _ in s.transport.seen if who == "decoy"]


def test_blocking_leaves_ordinary_visitors_alone(stack):
    s = _blocking(stack())
    c = s.signed_in()
    assert [c.get(p).status_code for p in ("/dashboard", "/directory", "/search?q=report")] == [200, 200, 200]


def test_a_page_read_before_the_capture_comes_back_like_any_other_page(stack):
    """It used to be answered from the proxy's memory alone: three times as fast as the site and
    without the application's own headers. One request told the attacker they were caught."""
    s = stack()
    caught, honest = s.signed_in(), s.signed_in()
    first = [c.get("/profile/3").text for c in (caught, honest)]
    caught.get("/search", params={"q": UNION})
    asked = s.transport.reached("decoy", "/profile/3")
    pages = [c.get("/profile/3") for c in (caught, honest)]
    assert [p.text for p in pages] == first                             # what they saw, unchanged
    assert s.transport.reached("decoy", "/profile/3") == asked + 1      # the time a page takes
    assert s.transport.reached("target", "/profile/3") == 3             # and nothing from the real site
    names = [[k.lower() for k, _ in p.headers.raw] for p in pages]
    assert names[0] == names[1]
    last = [r for r in s.proxy.log.read() if "replayed" in r.run.notes][-1]
    assert last.decision.action == "divert" and "not scored" not in last.run.notes


def test_a_page_read_before_the_capture_survives_a_dead_decoy(stack):
    s = stack()
    c = s.signed_in()
    first = c.get("/profile/3").text
    c.get("/search", params={"q": UNION})
    s.transport.decoy_down = True
    assert c.get("/profile/3").text == first and s.transport.reached("target", "/profile/3") == 1
