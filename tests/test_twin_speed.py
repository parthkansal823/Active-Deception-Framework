"""
A long page must not take a caught visitor longer. On 2026-12-29 two stars in a page of 36,000 characters made the decoy 36% slower than the
application, and one request told which was which 94 times in 100. The rehearsal of the reported run found it (tools/timing_equivalence.py).
"""

from __future__ import annotations

import random
import re
import time

from adf.decoy import twin
from tests.test_own_view_overlap import overlay  # noqa: F401  (fixture)

#: How values shown in part were looked for before: slow, and what is right by definition.
SLOW = re.compile(r"(?=[^\s\"'<>,:]{5})[^\s\"'<>,:*]*\*[^\s\"'<>,:]*")


def test_values_shown_in_part_are_found_as_before():
    rng = random.Random(1)
    for _ in range(20_000):
        text = "".join(rng.choices("ab1@.\\/-*** \t\n\"'<>,:\u00a0é", k=rng.randint(0, 40)))
        told: list[str] = []
        want = SLOW.sub(lambda m: told.append(m[0]) or f"[{m[0]}]", text)
        seen: list[str] = []
        assert twin.each_masked(text, lambda hidden: seen.append(hidden) or f"[{hidden}]") == want
        assert seen == told


def test_two_stars_in_a_long_page_cost_nothing_much(overlay):  # noqa: F811
    words = random.Random(2)
    page = " ".join('"' + "".join(words.choices("abcdefghijklmnop/._-", k=words.randint(3, 40))) + '":' for _ in range(1500)) + " <sup>*</sup> see <b>*</b> below"

    def least(what) -> float:
        times = []
        for _ in range(9):
            began = time.perf_counter()
            what()
            times.append(time.perf_counter() - began)
        return min(times)
    known = twin.Own()
    assert least(lambda: overlay.for_owner(known, page)) < 2 * least(lambda: overlay.for_visitor(known.values, page)) + 0.0005


def test_a_value_shown_in_part_becomes_the_visitors_own(overlay):  # noqa: F811
    """Through the whole translation, not only the search for stars."""
    own = overlay.account("person1@real.test")
    real = f"{1:032x}"
    invented, hide = overlay.fake_of[real], lambda v: "*" * (len(v) - 4) + v[-4:]
    page = f'{{"to": "{hide(invented)}", "note": "/* no value */ see *** and a*b"}}'
    assert overlay.for_owner(own, page) == page.replace(hide(invented), hide(real))
    assert overlay.for_owner(twin.Own(), page) == page, "somebody else sees the invented one"
