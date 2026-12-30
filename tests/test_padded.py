"""The frozen meter takes length and failed logins for good signs, so an injection could hide behind a lot of either."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adf.features import SessionFeatureExtractor
from adf.proxy.dialect import FITTED, Dialect
from adf.schema import Record
from target_app.otp import otp_for
from tests.test_containment import REAL_HASHES, UNION, stack  # noqa: F401
from tools import padded_portal

OWN = next(h for h in REAL_HASHES if h not in padded_portal.HASHES)
LONGEST = int(FITTED["mal_input_length"])
#: Never more than 1, so there is no more of it to send.
BOUNDED = {"mal_param_mutation"}


def _ask(s, padding: int, failures: int = 0):
    c = s.client()
    for i in range(failures):
        c.post("/login", data={"username": "a.mirza", "password": f"wrong{i}"})
    c.post("/login", data={"username": "a.mirza", "password": "Summer2024!"})
    assert c.post("/otp", data={"code": otp_for(1)}).status_code == 200
    c.get("/directory"), c.get("/search", params={"q": "policy"})
    return c.get("/search", params={"q": UNION.replace("' UNION", f"'/*{'a' * padding}*/ UNION")})


def test_every_good_sign_that_can_be_piled_up_has_a_limit():
    m = json.loads(Path("data/models/meter.json").read_text())["malice"]
    assert {name for name, w in zip(m["feature_names"], m["weights"], strict=True) if w < 0} - BOUNDED == set(FITTED), "a refitted meter needs another list"
    assert type(Dialect().extractor()) is SessionFeatureExtractor, "off by default"


@pytest.mark.parametrize("padding", [0, 80, 300, 1000, 20_000])
def test_filler_does_not_hide_an_injection(stack, padding):
    s = stack()
    s.proxy.dialect = Dialect(within=True)
    r = _ask(s, padding)
    assert s.transport.reached("decoy", "/search") == 1 and not any(h in r.text for h in REAL_HASHES - {OWN})


def test_failed_logins_do_not_hide_an_injection(stack):
    s = stack()
    s.proxy.dialect = Dialect(within=True)
    r = _ask(s, 0, failures=200)
    assert s.transport.reached("decoy", "/search") == 1 and not any(h in r.text for h in REAL_HASHES - {OWN})


@pytest.mark.parametrize("much", [(1000, 0), (0, 200)])
def test_they_did_before(stack, much):
    assert sum(h in _ask(stack(), *much).text for h in REAL_HASHES) == len(REAL_HASHES)


def test_shorter_inputs_are_measured_as_before():
    for text in ("", "policy", "x" * LONGEST):
        r = Record()
        r.request.method, r.request.path, r.request.query_params = "GET", "/search", {"q": [text]}
        assert Dialect(within=True).extractor().observe(r) == SessionFeatureExtractor().observe(r)
    r.request.query_params = {"q": ["x" * 500 + "'"]}
    ours, theirs = Dialect(within=True).extractor().observe(r), SessionFeatureExtractor().observe(r)
    assert ours.pop("mal_input_length") == LONGEST and theirs.pop("mal_input_length") == 501 and ours == theirs


def test_the_plan_of_the_evaluation():
    everybody = padded_portal.plan(2)
    assert len(everybody) == len(set(everybody)) == 2 * (3 * (1 + 4 * 3 + 4) + 4 * 5)
    rows = [{"stream": s, "what": w, "filler": n, "where": p, "moved": s == "attack" and n < 300, "hashes": 11 * (s == "attack" and w == "dump" and n >= 300)} for s, w, n, p, _ in everybody]
    got = padded_portal.summary(rows)
    assert got["caught_by_filler"] == {"0": "6/6", "100": "18/18", "300": "0/18", "1000": "0/18", "5000": "0/18"}
    assert set(got["caught_by_failed_logins"].values()) == {"6/6"} and got["sessions_that_got_real_hashes"] == "18/102" and got["real_hashes"] == 198 and set(got["honest_moved_by_text"].values()) == {"0/10"}
