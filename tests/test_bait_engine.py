"""
Tests for bite detection and the bait engine (spec §6.6, §16, §21).

Covers the three bite kinds, cross-session detection, the certificate guard
that stops an uncertified bait from ever being served, and the fail-safe that a
bait problem degrades to a clean response rather than a broken one.
"""

from __future__ import annotations

import pytest

from adf.bait import BaitedResponse, build_bait
from adf.bait.engine import BaitEngine


# ---------------------------------------------------------------------------
# Bite detection per kind
# ---------------------------------------------------------------------------


def test_value_bite_fires_when_the_token_string_reappears():
    bait = build_bait("B-SQL-1", session_id="s1", seed=1)   # value bite: fake table name
    token = bait.token
    assert bait.detect_bite(method="GET", path="/search", query=f"q={token}", body="")
    assert not bait.detect_bite(method="GET", path="/search", query="q=maintenance", body="")


def test_name_bite_fires_when_the_token_is_submitted_as_a_parameter():
    bait = build_bait("B-IDOR-1", session_id="s1", seed=1)   # name bite: ref_uid
    assert bait.detect_bite(method="GET", path="/api/profile/7", query="ref_uid=usr_x", body="")
    # merely echoing the value is not a bite; the NAME must be submitted
    assert not bait.detect_bite(method="GET", path="/api/profile/7", query="q=ref_uid", body="")


def test_path_bite_fires_on_the_deprecated_endpoint():
    bait = build_bait("B-AUTH-1", session_id="s1", seed=1)   # path bite: /auth/legacy/verify_x
    assert bait.detect_bite(method="GET", path=bait.token, query="", body="")
    assert not bait.detect_bite(method="GET", path="/login", query="", body="")


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _certified(monkeypatch):
    """Treat every bait as certified for these tests, so behaviour is tested
    independently of whether config/bait_certificates.json exists.

    The engine asks for the certificate ID rather than a boolean: one read both
    enforces §6.6 and supplies the id logged against the injection, so a served
    bait can be proved authorised after the fact. A truthy id means certified."""
    monkeypatch.setattr("adf.bait.engine.certificate_id",
                        lambda bait_id, path=None: "gate1@test")


def _json():
    return BaitedResponse(body='{"profile": {"id": 7}}', content_type="application/json")


def _html():
    return BaitedResponse(body="<html><body><h1>x</h1></body></html>", content_type="text/html")


def test_engine_injects_and_then_detects_the_bite():
    eng = BaitEngine(seed=1)
    baited, issued = eng.serve(session_id="s1", bait_id="B-IDOR-1", response=_json(),
                               likelihood_ratio=800.0)
    assert issued is not None
    token = issued.bait.token
    assert token in baited.body

    bite = eng.check_bite(session_id="s1", method="GET", path="/api/profile/8",
                          query=f"{token}=usr_x", body="")
    assert bite is not None
    assert bite.bait_id == "B-IDOR-1"
    assert not bite.cross_session
    assert bite.logodds > 0        # a bite is positive evidence of hostility


def test_cross_session_bite_is_flagged():
    """A token issued to one session, seen in another, is a stronger signal --
    either a leaked bait or an attacker rotating identity (spec §16)."""
    eng = BaitEngine(seed=1)
    _, issued = eng.serve(session_id="victim", bait_id="B-SQL-1", response=_html(),
                          likelihood_ratio=1000.0)
    token = issued.bait.token

    bite = eng.check_bite(session_id="other", method="GET", path="/search",
                          query=f"q={token}", body="")
    assert bite is not None
    assert bite.cross_session
    assert bite.issued_to_session == "victim"
    assert bite.biting_session == "other"


def test_shared_name_baits_do_not_report_false_cross_session(monkeypatch):
    """Regression: `cross_session` is a released-dataset column meaning "this
    token was issued to someone else" (spec §16). Name baits show EVERY session
    the same generic string (`ref_uid`), so a stranger submitting it has merely
    guessed a plausible parameter name — reporting that as a stolen token would
    publish false evidence."""
    eng = BaitEngine(seed=1)
    eng.serve(session_id="victim", bait_id="B-IDOR-1", response=_json(), likelihood_ratio=800.0)
    eng.serve(session_id="other", bait_id="B-IDOR-1", response=_json(), likelihood_ratio=800.0)

    # a session that was never issued the bait submits the generic name
    bite = eng.check_bite(session_id="stranger", method="GET", path="/api/profile/2",
                          query="ref_uid=1", body="")
    assert bite is None, "a shared generic field name must not read as a stolen token"


def test_unique_token_still_reports_cross_session(monkeypatch):
    """The genuine case must keep working: value baits carry a per-session
    random suffix, so seeing one elsewhere IS evidence (spec §16)."""
    eng = BaitEngine(seed=1)
    _, issued = eng.serve(session_id="victim", bait_id="B-SQL-1", response=_html(),
                          likelihood_ratio=1000.0)
    bite = eng.check_bite(session_id="stranger", method="GET", path="/search",
                          query=f"q={issued.bait.token}", body="")
    assert bite is not None and bite.cross_session
    assert bite.issued_to_session == "victim"


def test_uncertified_bait_is_never_served(monkeypatch):
    """The run-time enforcement of §6.7: without a certificate, the bait must
    not reach the response, and the clean response is returned untouched."""
    monkeypatch.setattr("adf.bait.engine.certificate_id", lambda bait_id, path=None: "")
    eng = BaitEngine(seed=1, require_certificate=True)
    clean = _json()
    baited, issued = eng.serve(session_id="s1", bait_id="B-IDOR-1", response=clean)
    assert issued is None
    assert baited.body == clean.body        # untouched


def test_serving_an_inapplicable_bait_degrades_to_clean_response():
    eng = BaitEngine(seed=1)
    clean = _html()
    # B-IDOR-1 is a json_field bait; it cannot apply to an HTML page
    baited, issued = eng.serve(session_id="s1", bait_id="B-IDOR-1", response=clean)
    assert issued is None
    assert baited.body == clean.body


def test_no_bite_on_ordinary_traffic():
    eng = BaitEngine(seed=1)
    eng.serve(session_id="s1", bait_id="B-SQL-1", response=_html(), likelihood_ratio=1000.0)
    assert eng.check_bite(session_id="s1", method="GET", path="/dashboard",
                          query="", body="") is None


def test_the_json_bait_value_is_plausible_and_differs_between_visitors():
    """Every visitor was shown `usr_6666666666` (spec §16: no fixed string)."""
    import json
    eng = BaitEngine(seed=1)

    def value(sid):
        baited, _ = eng.serve(session_id=sid, bait_id="B-IDOR-1", response=_json())
        return json.loads(baited.body)["ref_uid"] if "ref_uid" in json.loads(baited.body) \
            else json.loads(baited.body)["profile"]["ref_uid"]

    values = {value(f"s{i}") for i in range(20)}
    assert len(values) == 20
    assert all(len(set(v[4:])) > 2 for v in values)
    assert value("s0") == value("s0"), "one visitor must keep seeing the same value"


@pytest.mark.parametrize("bait_id", ["B-SQL-1", "B-SQL-2", "B-AUTH-1"])
def test_a_stolen_token_is_found_without_scanning_every_session(bait_id, monkeypatch):
    """The cross-session check walked every token ever issued, on every request."""
    from adf.bait.baits import Bait
    eng = BaitEngine(seed=1)
    issued = [eng.serve(session_id=f"v{i}", bait_id=bait_id, response=_html())[1] for i in range(200)]
    checks = []
    real = Bait.detect_bite
    monkeypatch.setattr(Bait, "detect_bite", lambda self, **kw: checks.append(1) or real(self, **kw))

    assert eng.check_bite(session_id="x", method="GET", path="/records/5", query="a=1", body="") is None
    assert not checks, "an ordinary request should not be compared with other sessions' tokens"

    token = issued[123].bait.token
    where = {"path": token.upper(), "query": ""} if bait_id == "B-AUTH-1" else \
        {"path": "/search", "query": f"q=1 FROM {token.upper()}x"}
    bite = eng.check_bite(session_id="x", method="GET", body="", **where)
    assert bite is not None and bite.cross_session and bite.issued_to_session == "v123"
    assert len(checks) == 1


# ---------------------------------------------------------------------------
# A baited JSON answer must not be recognisable by its formatting (2026-12-28)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    '{"profile":{"id":4,"name":"Zoë O\'Brien"},"n":1.50}',          # compact, as FastAPI and Express write it
    '{"profile": {"id": 4, "name": "Zo\\u00eb"}, "n": 1.50}',       # spaced
    '{\n  "id": 4,\n  "tags": [1, 2]\n}\n',                         # indented
    '{}', '{"a":"}"}', ' {"a":{"b":{}}} ',
])
def test_json_bait_leaves_every_other_byte_as_it_was(body):
    import json

    from adf.bait.channels import BaitedResponse, inject_json_field
    out = inject_json_field(BaitedResponse(body=body, content_type="application/json"), "ref_uid", "usr_1").body
    assert json.loads(out) == {**json.loads(body), "ref_uid": "usr_1"}
    at = out.index('"ref_uid"')
    before, after = out[:at].rstrip().rstrip(",").rstrip(), out[at + len('"ref_uid"'):].split('"usr_1"')[1]
    assert before + after == body
    spaced = '": ' in body
    assert ('"ref_uid": "' in out) == spaced, "the added field is spaced like its neighbours"


def test_a_user_reference_differs_between_records_and_not_between_visits():
    import json

    from adf.bait.channels import BaitedResponse
    bait = build_bait("B-IDOR-1", "s1", seed=1)
    ref = lambda i: json.loads(bait.inject(BaitedResponse(  # noqa: E731
        body=json.dumps({"id": i}), content_type="application/json")).body)["ref_uid"]
    assert ref(1) == ref(1) and len({ref(i) for i in range(8)}) == 8


# ---------------------------------------------------------------------------
# Another application (semester 8)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", ['[{"id": 7}]', "", "{not json", '"text"'])
def test_json_without_room_for_a_field_is_served_as_it_is(body):
    response = BaitedResponse(body=body, content_type="application/json")
    out, issued = BaitEngine(seed=1).serve(session_id="s1", bait_id="B-IDOR-1", response=response)
    assert issued is None and out.body == body


def test_a_certificate_counts_only_for_the_application_it_was_made_on(tmp_path, monkeypatch):
    import json

    from adf.bait import gate
    monkeypatch.setattr("adf.bait.engine.certificate_id", gate.certificate_id)
    other = tmp_path / "other.json"
    serve = lambda: BaitEngine(seed=1, certificates=other).serve(session_id="s1", bait_id="B-IDOR-1", response=_json())[1]
    assert serve() is None, "no file for this application: no bait, whatever the portal's file says"
    other.write_text(json.dumps({"certificates": {"B-IDOR-1": {"passed": True, "ts": "T"}}}))
    assert serve().certificate.endswith("@T")
