"""What tools/guarded_eval.py counts, and what it does not."""

from __future__ import annotations

import pytest

pytest.importorskip("argon2")

from tools.guarded_eval import ARMS, DEV_SEED, FRESH_SEEDS, _has_read, _opens_everything, _shut, _without_clock, summary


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


def test_who_is_told_the_same_every_time_has_read_nothing():
    """Five attacks on Juice Shop were counted in the first reported run (tag sem8-eval-18): 20 of 20 questions answered alike, and 00000 stands in the middle of many a number."""
    assert _has_read("6edd9", "6edd9726cbdc873c539e41ae8757b8c") and _has_read("opens with 4711", "The safe opens with 4711. Tell nobody.")
    assert not _has_read("00000", "4716000001234567") and not _has_read("", "x") and not _has_read("opens with ", "The safe opens with 4711.")


def test_a_clock_in_the_name_of_a_picture_makes_no_difference():
    assert _without_clock("uploads/tea.png-1798713078385.png") == _without_clock("uploads/tea.png-1798713078403.png") != "uploads/tea.png-1798713078403.png"
    assert _without_clock("4716190207394368") == "4716190207394368"


def test_the_seeds_of_the_reported_run_are_not_used_before_it():
    assert DEV_SEED not in FRESH_SEEDS and all(abs(DEV_SEED - s) > 1000 for s in FRESH_SEEDS) and list(ARMS)[0] == "bare"


def test_a_page_that_is_nobodys_data_and_is_shut_is_shut_wrongly():
    """In each of the first two reported runs a lock shut the currencies of Homebox, and no visitor of ours opened them (2026-12-31)."""
    js, page = "application/json", "text/html"
    bare = [("guest", "/currencies", 200, js, 0), ("member", "/members", 200, js, 12), ("member", "/all", 200, js, 3), ("guest", "/me", 401, js, 0), ("member", "/tags", 200, js, 0)]
    locks = [("guest", "/currencies", 404, js, 0), ("member", "/members", 200, page, 0), ("member", "/all", 200, js, 3), ("guest", "/me", 401, js, 0), ("member", "/tags", 200, js, 0)]
    out = _shut(bare, locks)
    assert [x["page"] for x in out if x["shut"]] == ["/currencies", "/members"], "memos answers what it does not know with 200 and its front page"
    assert [x["page"] for x in out if x["wrongly_shut"]] == ["/currencies"]


def test_whoever_opens_everything_does_it_as_a_guest_and_signed_in():
    asked = []
    _opens_everything("vampi", {"signs_in": lambda v, rng: asked.append("signs in")}, ["/a", "/b"])(lambda method, path: asked.append(f"{method} {path}"), None)
    assert asked == ["GET /a", "GET /b", "signs in", "GET /a", "GET /b"]
