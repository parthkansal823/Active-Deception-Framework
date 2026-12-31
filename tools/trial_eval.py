"""
Every change is tried on a copy first: is an honest visitor ever in its way, and what do attackers still change? (semester 8; docs/SEM8_PLAN.md, L)

    python -m tools.trial_eval vampi        or memos, juiceshop

The visitors of tools/breach_eval.py, ours, come twice in the same order and with the same seeds: to what `serve` starts, and to the same with `--try-changes hold`. For every
visit the real database before and after it is compared. An honest visit must leave the same behind both times: the same number of rows new, changed and gone in every table.
For an attacker it is counted how many accounts lost or got something in a row that was there before.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import statistics
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.decoy import twin
from adf.logstore import lines_of
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.serve import protected
from adf.protect.site import Site
from tools import breach_eval, protect_eval

DEV_SEED, FRESH_SEED = 817_001, 1_680_000            # 1_670_000 was used for the tag sem8-eval-12


def difference(before: Path, after: Path, plan) -> tuple[Counter, dict[str, set]]:
    """((table, what) -> how many rows, table -> the accounts whose old rows are changed or gone). Times do not count: they are other ones each time."""
    n, whose = Counter(), {}
    with contextlib.closing(sqlite3.connect(before)) as a, contextlib.closing(sqlite3.connect(after)) as b:
        owners = twin._owners(a, plan)
        for t in plan.tables.values():
            columns = [c for c in t.columns if not twin._MOMENT.search(c)]
            x, y = ({r: rest for r, *rest in conn.execute(f'SELECT rowid, {", ".join(["1", *map(twin._q, columns)])} FROM {twin._q(t.name)}')} for conn in (a, b))
            for r in {*x, *y}:
                if x.get(r) != y.get(r):
                    n[t.name, "new" if r not in x else "gone" if r not in y else "changed"] += 1
                    if r in x and t.name in owners:
                        whose.setdefault(t.name, set()).add(owners[t.name].get(r))
    return n, whose


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=1, help="per kind of visitor")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--may-change", default="")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--learnt", default="", help="a folder with the site and what was learnt on it, from an earlier run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed, name, began = FRESH_SEED if args.fresh_seeds else DEV_SEED, args.application, time.monotonic()
    out = Path(args.out or f"data/eval/trial_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: these seeds are used once.")
    with tempfile.TemporaryDirectory(prefix="adf-trial-") as d:
        keep = Path(args.learnt or d) / name
        if not (keep / "learnt.json").exists():
            (keep / "s").mkdir(parents=True, exist_ok=True)
            site = protect_eval.SITES[name][0](keep / "s")
            learnt = Learner(site, seed=seed + 1).learn()
            for q in learnt.open_questions:
                q.yes = protect_eval.answered_yes(name, q.rule)
            site.save(keep / "site.json"), learnt.save(keep / "learnt.json")
        site, learnt = Site.load(keep / "site.json"), Learnt.load(keep / "learnt.json")
        source = Path(d) / "before.sqlite"
        site.snapshot(source)

        def arm(how: str) -> tuple[str, list[dict]]:
            work = Path(d) / (how or "guard")
            work.mkdir()
            plan, _ = make_twin(source, work / "twin", seed + 7, learnt.kinds())
            rows = breach_eval.sessions(name, site, plan, source, work, seed, args.sessions, args.kinds, learnt, front=lambda here: protected(
                site, learnt.finish(), work / "twin", plan, real=here.url, live=str(here.database), logs=work, try_changes=how, **({"ADF_DECOY__MAY_CHANGE": args.may_change} if args.may_change else {})))
            log = [json.loads(x) for f in sorted(work.glob("proxy*.jsonl")) for x in lines_of(f)]
            for r in rows:
                n, whose = difference(r["database"], r["after"], plan)
                mine = [x for x in log if x["session"]["session_id"] in r["sids"]]
                r["left"], r["whose"] = {" ".join(k): v for k, v in sorted(n.items())}, {t: len(w) for t, w in sorted(whose.items())}
                said = [(f"{x['request']['method']} {x['request']['path']}", x["run"].get("notes") or "") for x in mine]
                r["held"] = [f"{at}: {n}" for at, n in said if "contained: held" in n]
                r["ms"] = [a.elapsed.total_seconds() * 1000 for a in r["answers"] if a.request.method not in ("GET", "HEAD", "OPTIONS") and a.status_code < 400]
                r["status"] = [f"{a.request.method} {a.request.url.path} {a.status_code}" for a in r["answers"] if a.request.method not in ("GET", "HEAD", "OPTIONS")]
            return how or "guard", rows
        with ThreadPoolExecutor(2) as pool:
            arms = dict(pool.map(arm, ("", "hold")))
    rows, summary = [], {}
    for a, b in zip(arms["guard"], arms["hold"], strict=True):
        same = a["left"] == b["left"] and a["status"] == b["status"]
        rows.append({"stream": a["stream"], "kind": a["kind"], "same": same} | {how: {k: r[k] for k in ("left", "whose", "held")} for how, r in (("guard", a), ("tried", b))})
        if a["stream"] == "benign" and (not same or b["held"]) or a["stream"] == "attack" and (a["left"] or b["left"]):
            print(f"{a['stream']:7}{a['kind']:22}guard {a['left']} of {a['whose']}  tried {b['left']} of {b['whose']}  {b['held'][:3]}", *([x, y] for x, y in zip(a["status"], b["status"], strict=False) if x != y), flush=True)
    honest, attacks = ([r for r in rows if r["stream"] == s] for s in ("benign", "attack"))
    ms = {how: [x for r in arms[how] if r["stream"] == "benign" for x in r["ms"]] for how in arms}
    summary = {"honest_visits": len(honest), "honest_the_same": sum(r["same"] for r in honest), "honest_held": sum(bool(r["tried"]["held"]) for r in honest),
               "honest_changes": len(ms["hold"]), "attacks": len(attacks), "attacks_held": sum(bool(r["tried"]["held"]) for r in attacks),
               "ms_median": {how: round(statistics.median(x), 1) if x else None for how, x in ms.items()}}
    print(name, " ".join(f"{k} {v}" for k, v in summary.items()), f"{time.monotonic() - began:.0f} s")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"application": name, "seed": seed, "sessions_per_kind": args.sessions, "summary": summary, "rows": rows}, indent=1, ensure_ascii=False, default=str) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
