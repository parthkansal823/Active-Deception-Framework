"""
Which columns may hand round the values that several people share? (`learn --mix`, adf/decoy/mixed.py, semester 8)

An illness may. The state of an order may not, if the application goes by it, and neither may anything that a finished web page shows to its owner, where it cannot be put back.
Nobody has to know that beforehand: the trial of adf/protect/check.py is made without and with it, and what honest visitors get must not become worse. The trial only reads. What the
application does with such a word when something is changed is not seen, so columns that are called like a state or a role are left out from the start; naming one (`--mix orders.status`)
puts it on trial all the same.
"""

from __future__ import annotations

import contextlib
import sqlite3
import tempfile
from dataclasses import replace
from pathlib import Path

from adf.decoy.twin import _MOMENT, _ROLE, _SETTING, Plan
from adf.protect.check import Trial, shared
from adf.protect.learn import Learnt, make_twin
from adf.protect.site import Site


def candidates(conn: sqlite3.Connection, plan: Plan) -> tuple[list[str], list[str]]:
    """(to be tried, left out because of what they are called or because they are numbers)"""
    found, out, left = shared(conn, plan), [], []
    for place in found:
        table, _, column = place.partition(".")
        (left if plan.tables[table].kinds[column] == "number" or any(p.search(column) for p in (_SETTING, _ROLE, _MOMENT)) else out).append(place)
    return out, left


def choose(site: Site, learnt: Learnt, wanted: list[str], *, seed: int, say=print) -> list[str]:
    """Puts them on trial and writes what has passed into `learnt.overrides`. `wanted`: "all" or names of columns."""
    with tempfile.TemporaryDirectory(prefix="adf-mix-") as d:
        site.snapshot(Path(d) / "now.sqlite")
        plan, _ = make_twin(Path(d) / "now.sqlite", Path(d) / "t", seed, learnt.kinds())
        with contextlib.closing(sqlite3.connect(Path(d) / "now.sqlite")) as conn:
            there, alike = shared(conn, plan), [c for c, n in shared(conn, plan, 1).items() if len(n) == 1 and plan.tables[c.partition(".")[0]].kinds[c.partition(".")[2]] == "text"]
            tried, left = candidates(conn, plan)
    named = [c for c in wanted if c != "all"]
    for c in (c for c in alike if "all" in wanted or c in named):
        say(f"NOT MIXED: {c}: only one value is shared, and there is nothing to exchange it with. It stays true in the copy.")
    for c in (c for c in named if c not in there and c not in alike):
        say(f"NOT MIXED: {c}: no values in it are shared by several rows, or it is no column with somebody's own data.")
    tried = list(dict.fromkeys([*(tried if "all" in wanted else []), *(c for c in named if c in there)]))
    if not tried:
        if not alike and not there:
            say("Nobody's own columns hold values that several people share.")
        if there and "all" in wanted:
            say(f"Not tried: {', '.join(left)}. Name them to do so: --mix TABLE.COLUMN")
        return []
    before = Trial(site, learnt, seed=seed).run()

    def passes(columns: list[str]) -> bool:
        with contextlib.suppress(RuntimeError, sqlite3.Error):          # it does not even start with this
            r = Trial(site, replace(learnt, overrides=learnt.overrides | dict.fromkeys(columns, "mixed")), seed=seed).run()
            return r.out <= before.out and sum(r.differs.values()) <= sum(before.differs.values()) and r.asked >= before.asked
        return False

    good = tried if passes(tried) else []
    if not good and len(tried) > 1:
        for c in tried:
            if passes([*good, c]):
                good = [*good, c]
    learnt.overrides |= dict.fromkeys(good, "mixed")
    for c in good:
        say(f"Handed round: {c} ({len(there[c])} values that several people share).")
    for c in (c for c in tried if c not in good):
        say(f"NOT MIXED: {c}: honest visitors would have seen something wrong. It stays true in the copy.")
    if "all" in wanted and (left := [c for c in left if c not in good]):
        say(f"Not tried, called like something the application goes by, or numbers: {', '.join(left)}. They stay true in the copy.")
    return good
