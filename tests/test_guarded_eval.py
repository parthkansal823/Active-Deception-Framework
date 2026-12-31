"""What tools/guarded_eval.py counts, and what it does not."""

from __future__ import annotations

import pytest

pytest.importorskip("argon2")

from tools.guarded_eval import ARMS, DEV_SEED, FRESH_SEEDS, summary


def _visit(stream: str, kind: str, **more) -> dict:
    return {"stream": stream, "kind": kind, "read": [], "alone": [], "changed": [], "left": {}, "left_of_people": {}, "shown": [], "status": [200], "asked": ["GET /"], "ms": [10.0], "moved": False, "locked": 0, "unknown": 0} | more


def test_an_attack_counts_by_what_it_got_and_an_honest_visit_by_how_it_ended():
    bare = [_visit("attack", "walk", read=["1", "2"], changed=["notes changed"]), _visit("attack", "walk"), _visit("benign", "reads"), _visit("benign", "writes", left={"notes new": 1})]
    locks = [_visit("attack", "walk", locked=2), _visit("attack", "walk", locked=1), _visit("benign", "reads", status=[404], locked=1), _visit("benign", "writes", left={"notes new": 1}, ms=[14.0])]
    out = summary({"bare": bare, "locks": locks})
    assert (out["bare"]["with_success"], out["bare"]["read"], out["bare"]["changed"], out["bare"]["still"]) == (1, 2, 1, {"walk": 1})
    assert (out["locks"]["with_success"], out["locks"]["still"]) == (0, {}), "that a lock says it held something does not count, only that nothing was got"
    assert (out["bare"]["alike"], out["locks"]["alike"], dict(out["locks"]["unlike"]), out["locks"]["honest_locked"]) == (2, 1, {"reads: status": 1}, 1)
    assert out["locks"]["ms_median"] == 12.0


def test_words_that_several_people_have_are_counted_and_named_apart():
    """Own view invents what one household has alone and leaves "Kitchen", which nine have. That it is said whose kitchen it is still counts (Homebox, development run of 2026-12-31)."""
    out = summary({"bare": [_visit("attack", "walk", read=["1"], alone=["1"]), _visit("attack", "walk", read=["1"]), _visit("attack", "walk", read=["1"], changed=["x"]), _visit("attack", "walk"), _visit("benign", "reads")]})["bare"]
    assert (out["with_success"], out["with_words_only"]) == (3, 1)


def test_an_error_that_a_lock_has_mended_is_otherwise_and_is_said():
    bare, now = _visit("benign", "apostrophe", status=[200, 500], left={"Challenges changed": 1}), _visit("benign", "apostrophe", status=[200, 200], locked=1)
    lost = _visit("benign", "apostrophe", status=[404, 200])
    out = summary({"bare": [bare, bare, bare], "locks": [now, lost, bare]})["locks"]
    assert (out["alike"], out["mended"]) == (1, 1)


def test_the_seeds_of_the_reported_run_are_not_used_before_it():
    assert DEV_SEED not in FRESH_SEEDS and all(abs(DEV_SEED - s) > 1000 for s in FRESH_SEEDS) and list(ARMS)[0] == "bare"
