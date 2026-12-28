"""The session-level decision model and the bait certificate."""

from __future__ import annotations

import random

import numpy as np
import pytest

from adf.config import costs
from adf.policy.engine import BaitLibrary
from adf.policy.sequential import BaitCertificate, SequentialModel, zero_events_upper_bound


@pytest.fixture(scope="module")
def effect():
    return next(e for e in BaitLibrary.load().effects() if e.bait_id == "B-SQL-1")


@pytest.mark.parametrize("requests,aware", [(1, 0.0), (5, 0.0), (8, 0.4)])
def test_planning_never_costs_more_than_the_per_request_rule(effect, requests, aware):
    m = SequentialModel(costs(), effect, requests, aware, grid=401)
    assert (m.optimal()[0] <= m.per_request_rule()[0] + 1e-9).all()


def test_costs_agree_with_the_frozen_table_at_the_ends(effect):
    m = SequentialModel(costs(), effect, 6, grid=401)
    value, actions = m.optimal()
    assert value[0] == pytest.approx(0.0), "a certainly honest visitor is left alone, free"
    assert value[-1] == pytest.approx(-20.0), "a certain attacker is diverted at once"
    never_divert = m._backward(lambda c, k: np.zeros(c.shape[1], dtype=int))[0]
    assert never_divert[-1] == pytest.approx(25.0), "never stopping one costs what the table says"


def test_actions_are_ordered_pass_bait_divert(effect):
    m = SequentialModel(costs(), effect, 10, 0.3, grid=801)
    chosen = m.optimal()[1][10, 0]
    assert (np.diff(chosen) >= 0).all() and set(chosen) == {0, 1, 2}


def test_refusing_bait_cannot_buy_unlimited_innocence(effect):
    """With a share of bait-aware attackers, silence clears a visitor only so far."""
    def belief_after(aware, refused, p=0.7):
        m = SequentialModel(costs(), effect, 40, aware)
        for k in range(refused):
            p = float(m._after(np.array([p]), k)[2][0])
        return p
    assert belief_after(0.0, 30) < 1e-6
    # no lower than if every curious attacker had been ruled out
    honest = (1 - effect.beta_benign) ** 30
    assert belief_after(0.3, 30) == pytest.approx(0.7 * 0.3 / (0.7 * 0.3 + 0.3 * honest), rel=1e-3)


def test_an_honest_visitor_is_rarely_certified_however_long_the_session(effect):
    rng, alpha, rate, certified = random.Random(4), 0.05, 0.02, 0
    for _ in range(3000):
        c = BaitCertificate(rate)
        for _ in range(120):
            c.observe(effect, bite=rng.random() < rate)
        certified += c.certifies(alpha)
    # three standard errors above alpha would mean the bound is broken
    assert certified / 3000 <= alpha + 3 * (alpha * (1 - alpha) / 3000) ** 0.5


def test_one_bite_certifies(effect):
    c = BaitCertificate(zero_events_upper_bound(7098))
    assert not c.certifies(0.01)
    c.observe(effect, bite=True)
    assert c.certifies(0.01)


def test_zero_events_bound_matches_the_rule_of_three():
    assert zero_events_upper_bound(1000) == pytest.approx(3 / 1000, rel=0.01)
