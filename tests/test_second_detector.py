"""The second detector: it asks a parser, filler and good signs do not help an attacker, and the first one is left as it was."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adf.features import ALL_FEATURES, MALICE_FEATURES
from adf.features.second import SecondExtractor, typed_values
from adf.meter import DualMeter
from adf.meter.sql_shape import injects
from adf.proxy.dialect import Dialect
from adf.proxy.proxy import METERS
from adf.schema import Record
from tools import train_second
from tools.attack_traffic import SQLI_PAYLOADS
from tools.foreign_inputs import inputs

HONEST = ["O'Brien", "o'saft", "Please select one of the dates from the list and order by Friday", "1950 or 1960", "rock 'n' roll", "it's 5 o'clock; don't drop the table from the union",
          "5' 11\"", "Q&A (part 2)", "https://portal.example.test/files/list?folder=a&year=2026#top", "2026-03-04;Travel;Lisbon;120.50;approved", "name = value", "C:\\Users\\me", "50% off -- today only", "", "'"]


@pytest.mark.parametrize("text", HONEST)
def test_what_people_type_is_not_sql(text):
    assert not injects(text)


@pytest.mark.parametrize("payload", [p for kind in SQLI_PAYLOADS.values() for p in kind if len(p) > 1])
def test_every_injection_that_is_sql_is_seen_with_any_amount_of_filler(payload):
    assert injects(payload) and injects(payload.replace(" ", "/**/")) and injects(payload.swapcase())
    assert injects(payload.replace(" ", f" /*{'x ' * 6000}*/ ", 1))


def test_nothing_that_is_typed_is_run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert injects("x'; ATTACH DATABASE 'stolen.db' AS s; --") and injects("1; VACUUM INTO 'copy.db'")
    assert not list(tmp_path.iterdir())


def test_no_sign_of_an_attack_speaks_for_the_visitor():
    second, first = (DualMeter.load(METERS[k]) for k in ("second", "first"))
    assert (second.malice.weights >= 0).all() and (first.malice.weights < 0).any()
    assert second.automation.to_dict() == first.automation.to_dict()
    zero = dict.fromkeys(ALL_FEATURES, 0.0)
    was = second.score(zero).malice
    for f in MALICE_FEATURES:
        assert second.score(zero | {f: 400.0}).malice >= was, f
    assert was < 0.5 < second.score(zero | {"mal_db_keyword_hits": 1.0, "mal_db_keyword_any": 1.0}).malice


def _record(path="/search", **request) -> Record:
    r = Record(source="proxy")
    r.request.method, r.request.path = "GET", path
    for k, v in request.items():
        setattr(r.request, k, v)
    return r


def test_the_features_keep_their_names_and_the_dialect_keeps_the_values_apart():
    assert isinstance(Dialect(second=True).extractor(), SecondExtractor) and not isinstance(Dialect(within=True).extractor(), SecondExtractor)
    assert set(SecondExtractor().observe(_record())) == set(ALL_FEATURES)
    body = json.dumps({"a": "it's", "b": "x' OR '1'='1"})
    seen = Dialect(second=True, login_path="/signin").for_meter(_record("/api/notes", method="POST", body=body, content_type="application/json"))
    assert "x' OR '1'='1" in typed_values(seen) and "it's" in typed_values(seen)


def test_the_traffic_it_is_measured_with_was_not_used_to_fit_it():
    source = Path(train_second.__file__).read_text(encoding="utf-8")
    assert "round2" not in source.replace("Round 2", "") and train_second.SEED == 700_000


def test_the_half_kept_aside_shares_no_file_and_no_line_with_the_other(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    for i in range(12):
        (data / f"sqli-{i}.txt").write_text(f"# said\n{i}%27+OR+1\n", encoding="utf-8")
    (data / "false_positives.txt").write_text("\n".join(f"line+{i}" for i in range(40)), encoding="utf-8")
    ours, theirs = inputs(tmp_path, False), inputs(tmp_path, True)
    assert ours.keys() & theirs.keys() == {"false_positives.txt"} and len(ours) + len(theirs) == 14
    assert not set(ours["false_positives.txt"]) & set(theirs["false_positives.txt"]) and "0' OR 1" in str({**ours, **theirs})
