"""An answer leaves when the page is due, whoever gave it."""

from __future__ import annotations

import asyncio
import random
import time

import pytest

from adf.proxy.clock import Clock


def _leaves(clock: Clock, times) -> list[float]:
    return [t + clock.wait("GET /a", t) for t in times]


def test_two_sides_with_other_speeds_leave_together():
    """A guess from one request was right in 88% of cases with these times, and has to come down to a coin toss."""
    rng, clock = random.Random(3), Clock()
    out = {"real": [], "decoy": []}
    for i in range(3000):
        for who in rng.sample(["real", "decoy"], 2):
            took = max(0.003, rng.gauss(0.00508 if who == "real" else 0.00448, 0.00035))
            left = took + clock.wait("GET /a", took)
            if i > 100:
                out[who].append(left + rng.gauss(0, 0.0002))            # the way back, the same for both
    slower = sum(a > b for a in out["real"][:800] for b in out["decoy"][:800]) / 800 ** 2
    assert 0.45 < slower < 0.60


def test_who_is_ready_early_waits_and_who_is_late_leaves_at_a_step():
    clock = Clock(share=0.5)
    _leaves(clock, [0.010] * 20)
    assert clock.wait("GET /a", 0.004) == pytest.approx(0.006)
    assert clock.wait("GET /a", 0.011) == pytest.approx(0.0015), "the next step after 10 ms is 12.5"


def test_nobody_waits_long_and_made_up_addresses_do_not_fill_the_memory():
    clock = Clock(most_ms=40, kinds=50)
    assert clock.wait("GET /a", 0.005) == 0, "nothing is known yet"
    _leaves(clock, [9.0] * 60)          # somebody sends slow requests to make everybody wait
    assert clock.wait("GET /a", 0.005) == pytest.approx(0.040)
    for i in range(500):
        clock.wait(f"GET /{'x' * i}", 0.001)
    assert len(clock._times) == 50


def test_pages_of_one_kind_share_a_time_and_other_kinds_do_not():
    assert Clock.kind("GET", "/api/users/12") == Clock.kind("GET", "/api/users/7") != Clock.kind("POST", "/api/users/7")
    clock = Clock()
    for _ in range(10):
        clock.wait("GET /slow", 0.030)
        clock.wait("GET /quick", 0.002)
    assert clock.due("GET /quick") == 0.002 and clock.due("GET /slow") == 0.030


def test_it_holds_back_for_as_long_as_it_says():
    clock = Clock()
    _leaves(clock, [0.020] * 10)

    async def one() -> float:
        began = time.perf_counter()
        await clock.hold("GET /a", began)
        return time.perf_counter() - began
    assert 0.0199 < min(asyncio.run(one()) for _ in range(5)) < 0.024
