"""The equivalence test must be able to say no: to a real difference, and to too little data."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from tools import timing_equivalence as T


def _times(factor: float, n: int, noise: float = 0.15):
    rng = random.Random(5)
    honest = [7 * rng.lognormvariate(0, noise) for _ in range(n)]
    return [factor * 7 * rng.lognormvariate(0, noise) for _ in range(n)], honest


@pytest.mark.parametrize(("factor", "n", "expected"), [
    (1.0, 100, True), (0.94, 100, True), (0.30, 100, False), (1.35, 100, False),
    (1.0, 3, False)])                       # equal, but nobody could know from three pairs
def test_it_accepts_only_what_it_has_shown(factor, n, expected):
    got = T.ratio_test(*_times(factor, n))
    assert got["equivalent"] is expected
    assert got["equivalent"] == (T.RATIO_MARGIN[0] < got["interval_90"][0] and got["interval_90"][1] < T.RATIO_MARGIN[1])


def test_the_p_value_against_a_direct_calculation():
    from scipy import stats
    values = [0.1, 0.2, 0.0, 0.15, 0.05, 0.12]
    low, high = stats.ttest_1samp(values, -0.5, alternative="greater"), stats.ttest_1samp(values, 0.5, alternative="less")
    assert T.tost(values, -0.5, 0.5)["p"] == pytest.approx(max(low.pvalue, high.pvalue))


def test_a_guess_is_a_coin_toss_or_certain():
    assert T.guess([1, 2, 3, 4], [1, 2, 3, 4]) == 0.5
    assert T.guess([1, 2, 3], [7, 8, 9]) == T.guess([7, 8, 9], [1, 2, 3]) == 1.0


@pytest.mark.parametrize("application", T.APPLICATIONS)
def test_the_stored_measurement_is_of_the_rules_in_the_plan(application):
    got = json.loads(Path(f"data/eval/timing_equivalence_{application}.json").read_text(encoding="utf-8"))
    assert tuple(got["ratio_margin"]) == T.RATIO_MARGIN == (0.80, 1.25) and got["alpha"] == 0.05
    app = T.APPLICATIONS[application]
    assert [list(got[k]["pages"]) for k in ("new", "read_before")] == [app.new, app.read_before]
