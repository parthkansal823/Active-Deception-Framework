"""The frozen meter takes length for a good sign, so an injection could hide behind filler."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adf.features import SessionFeatureExtractor
from adf.proxy.dialect import Dialect
from adf.schema import Record
from tests.test_containment import REAL_HASHES, UNION, stack  # noqa: F401
from tools import padded_portal

OWN = next(h for h in REAL_HASHES if h not in padded_portal.HASHES)
#: As config/system.yaml and the stacks have it.
LONGEST = 83


def _ask(s, padding: int):
    c = s.signed_in()
    c.get("/directory"), c.get("/search", params={"q": "policy"})
    return c.get("/search", params={"q": UNION.replace("' UNION", f"'/*{'a' * padding}*/ UNION")})


def test_the_limit_is_the_longest_input_the_meter_was_fitted_on():
    weight = dict(zip((m := json.loads(Path("data/models/meter.json").read_text())["malice"])["feature_names"], m["weights"], strict=True))["mal_input_length"]
    assert weight < 0, "a refitted meter may not need this"
    assert Dialect(longest=LONGEST).extractor().longest == LONGEST and type(Dialect().extractor()) is SessionFeatureExtractor, "off by default"


@pytest.mark.parametrize("padding", [0, 80, 300, 1000, 20_000])
def test_filler_does_not_hide_an_injection(stack, padding):
    s = stack()
    s.proxy.dialect = Dialect(longest=LONGEST)
    r = _ask(s, padding)
    assert s.transport.reached("decoy", "/search") == 1 and not any(h in r.text for h in REAL_HASHES - {OWN})


def test_it_did_before(stack):
    assert sum(h in _ask(stack(), 1000).text for h in REAL_HASHES) == len(REAL_HASHES)


def test_shorter_inputs_are_measured_as_before():
    for text in ("", "policy", "x" * LONGEST):
        r = Record()
        r.request.method, r.request.path, r.request.query_params = "GET", "/search", {"q": [text]}
        assert Dialect(longest=LONGEST).extractor().observe(r) == SessionFeatureExtractor().observe(r)
    r.request.query_params = {"q": ["x" * 500 + "'"]}
    ours, theirs = Dialect(longest=LONGEST).extractor().observe(r), SessionFeatureExtractor().observe(r)
    assert ours.pop("mal_input_length") == LONGEST and theirs.pop("mal_input_length") == 501 and ours == theirs


def test_the_plan_of_the_evaluation():
    everybody = padded_portal.plan(2)
    assert len(everybody) == len(set(everybody)) == 2 * (3 * (1 + 4 * 3) + 4 * 5)
    rows = [{"stream": s, "what": w, "filler": n, "where": p, "moved": s == "attack" and n < 300, "hashes": 11 * (s == "attack" and w == "dump" and n >= 300)} for s, w, n, p, _ in everybody]
    got = padded_portal.summary(rows)
    assert got["caught_by_filler"] == {"0": "6/6", "100": "18/18", "300": "0/18", "1000": "0/18", "5000": "0/18"}
    assert got["sessions_that_got_real_hashes"] == "18/78" and got["real_hashes"] == 198 and set(got["honest_moved_by_text"].values()) == {"0/10"}
