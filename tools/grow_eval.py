"""
The detector learns by itself, night after night. How does it do on the next day? (semester 8, docs/SEM8_PLAN.md, "the site attacks itself")

    python -m tools.grow_eval vampi --keep DIR --out data/eval/grow_vampi.json

The days and the practice of tools/practise_eval.py, one after the other. On the first day nobody attacks. Then every day some more kinds of attackers come, and those that came before come again.
Each detector is marked on a day before it learns from it:

    second     as delivered, never learns
    once       `teach` after the first day with attackers in it, and never again
    nightly    `teach` every night, from that day alone
    remembers  `grow --without-practice`: what the visitors have taught until now
    grows      `grow`: the same, and the site attacks itself on a copy every night

In which order the kinds come is chance, so it is tried in many orders, and every day is the first one in turn.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

import numpy as np

from adf.protect.grow import Memory, night
from adf.protect.teach import first_moved, learn, visits
from tools import breach_eval, practise_eval, teach_eval
from tools.judge_eval import known
from tools.teach_eval import count, day, dialect_of

ARMS = ("second", "once", "nightly", "remembers", "grows")
_DAYS: list[dict] = []


def _take(days: list[dict]) -> None:
    _DAYS[:] = days


def one_order(seed: int) -> dict:
    """The days in one order, and the kinds of attack in one order: [arm][day] -> counts"""
    rng, days = random.Random(seed), _DAYS[seed % len(_DAYS):] + _DAYS[:seed % len(_DAYS)]
    kinds = sorted({k for d in days for s, k, _ in d["who"].values() if s == "attack"})
    rng.shuffle(kinds)
    comes = {k: 1 + n * (len(days) - 1) // len(kinds) for n, k in enumerate(kinds)}              # the first day has none
    now: dict = {arm: (None, None) for arm in ARMS}
    memory, out = {arm: Memory() for arm in ("remembers", "grows")}, {arm: [] for arm in ARMS}
    for n, d in enumerate(days):
        seen = [v for v in d["visits"] if d["who"][v.session][0] == "benign" or comes[d["who"][v.session][1]] <= n]
        new = {s for s, (_, k, _) in d["who"].items() if comes.get(k) == n}
        for arm in ARMS:
            c = count(seen, d["who"], lambda v, by=now[arm]: first_moved(v, *by))
            first = count([v for v in seen if v.session in new], d["who"], lambda v, by=now[arm]: first_moved(v, *by))["counts"]
            out[arm].append({**c["counts"], "new": first["hostile"], "new_caught": first["caught"], "kinds": dict(c["kinds"])})
        if any(v.hostile for v in seen):
            now["nightly"] = learn(seen, d["about"])
            now["once"] = now["once"] if now["once"][0] else now["nightly"]
        for arm, own, vain in (("remembers", [], ()), ("grows", d["own"], ())):
            about = replace(d["about"], names=d["about"].names | (d["names"] if arm == "grows" else set()))
            found = night(memory[arm], [replace(v, session=f"{n}/{v.session}") for v in seen], [replace(v, session=f"{n}/{v.session}") for v in own], about, in_vain=vain, old=now[arm] if now[arm][0] else None)
            out[arm][-1] |= {"remembered": found.remembered, "taken": int(found.taken)}
            if found.lesson.taught:
                now[arm] = found.lesson.taught, np.array(found.lesson.weights)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=3)
    ap.add_argument("--days", type=int, default=5)
    ap.add_argument("--fresh-seeds", action="store_true", help="the days of practise_eval with the same option")
    ap.add_argument("--keep", required=True, help="where practise_eval has kept its days")
    ap.add_argument("--orders", type=int, default=20)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    name, keep, began = args.application, Path(args.keep), time.monotonic()
    seeds = (practise_eval.FRESH_SEEDS if args.fresh_seeds else teach_eval.DEV_SEEDS)[:args.days]
    site, learnt = known(name, keep / name, seeds[0])
    second, days = dialect_of(learnt.settings, "second"), []
    for seed in seeds:
        d = day(name, site, learnt, seed, args.sessions, "", keep / f"{name}-{seed}-{args.sessions}.json")
        p = practise_eval.practised(name, site, learnt, d, seed + 7, keep / f"{name}-{seed}-practice.json")
        days.append({"who": d["who"], "about": d["about"], "names": set(p["names"]), "visits": visits(d["records"], d["harmful"], second, d["in_vain"]), "own": visits(p["records"], p["harmful"], second)})
    with ProcessPoolExecutor(args.jobs, initializer=_take, initargs=(days,)) as pool:
        orders = list(pool.map(one_order, range(args.orders)))
    total = {arm: [dict(sum((Counter({k: v for k, v in o[arm][n].items() if k != "kinds"}) for o in orders), Counter())) for n in range(len(days))] for arm in ARMS}
    print(f"\n{name}: {len(days)} days, {args.orders} orders, {time.monotonic() - began:.0f} s")
    share = lambda x, a, b: f"{100 * x.get(a, 0) / x[b]:4.0f}%" if x.get(b) else "    -"
    for what, a, b in (("caught, of those who got something", "caught", "hostile"), ("caught on the first day of their kind", "new_caught", "new"), ("harmful requests answered", "answered", "harmful"), ("honest visitors moved", "moved", "honest")):
        print(f"  {what}")
        for arm in ARMS:
            print(f"    {arm:10}" + "  ".join(share(x, a, b) for x in total[arm]))
    if args.out:
        Path(args.out).write_text(json.dumps({"application": name, "seeds": seeds, "sessions": args.sessions, "orders": args.orders, "days": total, "each": orders}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
