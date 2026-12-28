"""
Deciding over a whole session instead of one request at a time (semester 8).

STATUS: analysis only. The live proxy still uses `voi.choose_action`; nothing here is
wired into it, and `tools/sequential_study.py` is what says whether it should be.

Two things the per-request rule cannot do:

1. PLAN AHEAD. `choose_action` prices one bait as if the session ended right after it.
   `SequentialModel` prices the rest of the session: each further request lets a hostile
   visitor take a little more, each further bait may settle the question. No new cost is
   invented. The frozen table charges 25 for never stopping an attacker; here that is
   spread evenly over the session's requests, so stopping halfway costs half.

2. LEARN FROM SILENCE. A bait that is ignored is evidence too (NOVELTY.md says so, but
   the running policy never applied it). Applied naively it is dangerous: an attacker
   who recognises bait would look more innocent with every bait refused. So attackers
   are a mixture, and a share `aware` never bites. Silence can then lower suspicion only
   as far as that share allows, however many baits are refused.

`BaitCertificate` is separate and needs no prior and no attacker model. It bounds how
often an honest visitor is ever certified as hostile, at any session length.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from adf.policy.voi import BaitEffect, choose_action


@dataclass
class SequentialModel:
    cost_table: object
    effect: BaitEffect
    requests: int                 # how many more requests the session will make
    aware: float = 0.0            # share of attackers who never act on bait
    grid: int = 2001
    _p: np.ndarray = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not 0.0 <= self.aware < 1.0:
            raise ValueError("aware must be in [0, 1)")
        self._p = np.linspace(0.0, 1.0, self.grid)

    def bite_probability(self, refused: int) -> float:
        """P(this attacker bites now | attacker, `refused` baits already ignored)."""
        silent = (1.0 - self.effect.beta_attack) ** refused
        curious = (1.0 - self.aware) * silent
        return self.effect.beta_attack * curious / (self.aware + curious)

    def _after(self, p, refused: int):
        """(P(bite), belief after a bite, belief after silence)."""
        a, b = self.bite_probability(refused), self.effect.beta_benign
        bite = p * a + (1 - p) * b
        with np.errstate(invalid="ignore", divide="ignore"):
            up = np.where(bite > 0, p * a / bite, p)
            down = np.where(bite < 1, p * (1 - a) / (1 - bite), p)
        return bite, up, down

    def _step_costs(self, p):
        c = self.cost_table.cost
        exposure = p * c("attack", "pass") / self.requests
        nuisance = (1 - p) * (c("benign", "bait") - c("benign", "pass"))
        divert = p * c("attack", "divert") + (1 - p) * c("benign", "divert")
        return exposure, nuisance, divert

    def _backward(self, choose):
        """Expected cost and action per (requests left, baits refused) on the belief grid.
        `choose(costs, refused)` picks the row of (pass, bait, divert) costs to follow."""
        p, n = self._p, self.requests
        exposure, nuisance, divert = self._step_costs(p)
        value = {k: np.zeros_like(p) for k in range(n + 1)}
        actions = {}
        for left in range(1, n + 1):
            new = {}
            for k in range(n - left + 1):
                bite, up, down = self._after(p, k)
                after_bait = (bite * np.interp(up, p, value[k])
                              + (1 - bite) * np.interp(down, p, value[k + 1]))
                costs = np.vstack([exposure + value[k], exposure + nuisance + after_bait, divert])
                actions[left, k] = choose(costs, k)
                new[k] = np.take_along_axis(costs, actions[left, k][None], axis=0)[0]
            value = {**value, **new}
        return value[0], actions

    def optimal(self):
        """The plan with the least expected cost over the whole session."""
        return self._backward(lambda costs, k: np.argmin(costs, axis=0))

    def per_request_rule(self):
        """What the shipped rule costs when judged over the same session."""
        order = {"pass": 0, "bait": 1, "divert": 2}
        cache: dict[int, np.ndarray] = {}

        def choose(costs, k):
            if k not in cache:
                cache[k] = np.array([order[choose_action(
                    x, self.cost_table, [self.effect], {self.effect.bait_id: k})[0]] for x in self._p])
            return cache[k]

        return self._backward(choose)

    def bands(self, actions, refused: int = 0) -> dict[str, float]:
        """Belief at which each action first applies, with the whole session ahead."""
        chosen = actions[self.requests - refused, refused]
        return {name: round(float(self._p[np.argmax(chosen == i)]), 4)
                for i, name in enumerate(("pass", "bait", "divert")) if (chosen == i).any()}


@dataclass
class BaitCertificate:
    """A running bet against "this visitor is honest".

    Each bait multiplies the stake by P(outcome | attacker) / P(outcome | honest). If an
    honest visitor bites with probability at most `honest_rate` at every bait, whatever
    came before, the expected stake never grows, and Ville's inequality gives

        P(an honest visitor's stake EVER reaches 1/alpha) <= alpha

    for a session of any length and for any rule choosing which bait to show next. It
    covers the bait evidence only, not diverts made on the passive score, and it is as
    good as `honest_rate`, which must be an upper bound rather than an estimate."""

    honest_rate: float
    stake: float = 1.0
    peak: float = 1.0

    def observe(self, effect: BaitEffect, *, bite: bool) -> float:
        a, b = effect.beta_attack, self.honest_rate
        self.stake *= a / b if bite else (1 - a) / (1 - b)
        self.peak = max(self.peak, self.stake)
        return self.stake

    def certifies(self, alpha: float) -> bool:
        return self.peak >= 1.0 / alpha


def zero_events_upper_bound(n: int, confidence: float = 0.95) -> float:
    """Exact upper bound on a rate after seeing no events in `n` independent trials."""
    return 1.0 - (1.0 - confidence) ** (1.0 / n)
