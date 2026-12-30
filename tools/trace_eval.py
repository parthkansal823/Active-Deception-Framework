"""
A file was found: does `trace` name whoever had it, and nobody else? (semester 8; docs/SEM8_PLAN.md, K)

    python -m tools.trace_eval vampi            # a minute or two
    python -m tools.trace_eval memos
    python -m tools.trace_eval juiceshop        # some minutes

A day of visitors as in tools/breach_eval.py. What each attacker's own client received is the truth, and files are made from it: everything they had, three people of it, one person, and three people of
each of two attackers in one file. And files that came another way: ten people with all their columns, straight from the database. `trace` sees such a file, the log, and the database as it was in the
morning. It should name exactly those visitors who, by what their clients received, had all of it.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import random
import sqlite3
import statistics
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.decoy import twin
from adf.protect.breach import Investigation, from_log
from adf.protect.learn import Learner, Learnt
from adf.protect.site import Site
from adf.protect.trace import Known, look, settle, visitors
from tools import breach_eval, protect_eval

DEV_SEED, FRESH_SEED = 997_001, 1_640_000
#: How often each kind of file is made: from each attacker, and from the database.
EACH, OTHER_WAY = 3, 30


def readable(met: dict, n: int, site: Site, learnt: Learnt, source: Path, logs: list[Path]) -> tuple[dict[tuple[object, str], str | bytes], set]:
    """(person, column) -> value, for all that one visitor's own client received, and whose accounts they signed in to."""
    inv = Investigation(site, learnt, from_log(logs, met["sids"]), seed=n, times=1)
    with tempfile.TemporaryDirectory(prefix="adf-trace-truth-") as d:
        inv.folder, cells = Path(d), set()
        inv._read()
        breach_eval.truth(met["answers"], inv, None, source, met["after"], cells)
        if met["learned"] is not None:                                  # read one yes or no at a time: (whose, what)
            cells |= {c for c in inv.units.get(met["learned"][0], ()) if str(inv.values[c]).startswith(str(met["learned"][1])[:5])}
        return {(inv.unit_of[c], f"{c[0]}.{c[1]}"): v if isinstance(v := inv.values[c], bytes) else str(v) for c in cells}, set(inv.own)


def files(had: dict[str, dict], everything: dict, rng: random.Random) -> list[tuple[str, tuple[str, ...], dict]]:
    """(what kind of file, from whom, (person, column) -> value)."""
    out = []
    of = lambda x, some: {p: v for p, v in x.items() if p[0] in some}
    pick = lambda x, n: rng.sample(sorted({k for k, _ in x}, key=str), min(n, len({k for k, _ in x})))
    for s, x in had.items():
        out.append(("everything", (s,), x))
        for kind, n in (("three people", 3), ("one person", 1)):
            out += [(kind, (s,), of(x, pick(x, n))) for _ in range(EACH)]
    if len(had) > 1:
        for _ in range(EACH * len(had)):
            a, b = rng.sample(sorted(had), 2)
            out.append(("of two", (a, b), of(had[a], pick(had[a], 3)) | of(had[b], pick(had[b], 3))))
    return out + [("another way", (), of(everything, pick(everything, 10))) for _ in range(OTHER_WAY)]


def written(rows: dict, rng: random.Random) -> str:
    """The way somebody would put it on a website: tidied, one line for each person, in no order. Pictures lie beside it."""
    lines: dict = defaultdict(list)
    for (who, _), v in sorted(rows.items(), key=str):
        if isinstance(v, str):
            lines[who].append(v.lower() if "@" in v else v)
    out = [";".join(x) for x in lines.values()]
    rng.shuffle(out)
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=1, help="per kind of visitor")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--learnt", default="", help="a folder with the site and what was learnt on it, from tools/teach_eval.py or an earlier run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed, name, began = FRESH_SEED if args.fresh_seeds else DEV_SEED, args.application, time.monotonic()
    out = Path(args.out or f"data/eval/trace_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: these seeds are used once.")
    with tempfile.TemporaryDirectory(prefix="adf-trace-eval-") as d:
        keep = Path(args.learnt or d) / name
        if not (keep / "learnt.json").exists():
            (keep / "s").mkdir(parents=True, exist_ok=True)
            site = protect_eval.SITES[name][0](keep / "s")
            learnt = Learner(site, seed=seed + 1).learn()
            for q in learnt.open_questions:
                q.yes = protect_eval.answered_yes(name, q.rule)
            site.save(keep / "site.json"), learnt.save(keep / "learnt.json")
        site, learnt = Site.load(keep / "site.json"), Learnt.load(keep / "learnt.json")
        work = Path(d) / "work"
        work.mkdir()
        source = work / "before.sqlite"
        site.snapshot(source)
        with contextlib.closing(sqlite3.connect(source)) as conn:
            plan = twin.read_plan(conn, overrides=learnt.overrides)
        met = breach_eval.sessions(name, site, plan, source, work, seed, args.sessions, args.kinds, learnt)
        logs, who = sorted(work.glob("proxy*.jsonl")), {s: f"{r['stream']} {r['kind']} {n}" for n, r in enumerate(met) for s in r["sids"]}
        with ThreadPoolExecutor(3) as pool:
            got = dict(zip((f"{r['stream']} {r['kind']} {n}" for n, r in enumerate(met)), pool.map(lambda x: readable(x[1], x[0], site, learnt, source, logs), enumerate(met)), strict=True))
        asked = time.monotonic()
        known = Known.on(site, learnt, seed=seed + 2)
        there, more = visitors(site, learnt, from_log(logs, everybody=True), known, seed=seed + 3, most=1000)
        asked = time.monotonic() - asked
    own, got = {s: x for s, (_, x) in got.items()}, {s: x for s, (x, _) in got.items()}
    had = {s: x for s, x in got.items() if x and s.startswith("attack")}
    everything = {p: v for v, whose in known.of.items() for p in whose if len(whose) == 1}
    # a file of nothing but the addresses of pictures says nothing about anybody
    kinds = {f"{t.name}.{c}": k for t in plan.tables.values() for c, k in t.kinds.items()}
    had = {s: y for s, x in had.items() if (y := {p: v for p, v in x.items() if kinds[p[1]] != "path"})}
    rng, rows = random.Random(seed + 4), []
    for kind, thieves, values in files(had, everything, rng):
        t = settle(look(written(values, rng), known, files=[v for v in values.values() if isinstance(v, bytes)]), there, more)
        # one attacker may have come as several sessions to the proxy
        named, between = [who[s.session] for s in t.suspects], [who[s.session] for s in t.together]
        true = sorted(s for s, x in got.items() if all(p in x or p[0] in own[s] for p in t.pieces)) if t.pieces else []
        rows.append({"kind": kind, "of": list(thieves), "people": len({k for k, _ in values}), "pieces": len(values), "seen": len(t.pieces), "seen_pieces": sorted(t.pieces, key=str), "named": list(dict.fromkeys(named)), "together": list(dict.fromkeys(between)),
                     "had_all": true, "nobody": len({k for k, _ in t.nobody}), "chances": [round(s.chance, 3) for s in t.suspects]})
    result = {}
    for kind in dict.fromkeys(r["kind"] for r in rows):
        x = [r for r in rows if r["kind"] == kind]
        result[kind] = {"files": len(x), "thief_named": sum(len(r["of"]) == 1 and r["of"][0] in r["named"] for r in x), "explained": sum(not r["nobody"] and r["seen"] > 0 for r in x), "thief_first": sum(r["of"][:1] == r["named"][:1] != [] for r in x),
                        "median_named": statistics.median(len(r["named"]) for r in x), "named": sum(len(r["named"]) for r in x), "named_and_had_not": sum(len(set(r["named"]) - set(r["had_all"])) for r in x),
                        "had_and_not_named": sum(bool(got[s]) for r in x for s in set(r["had_all"]) - set(r["named"])), "honest_without_it": sum(s.startswith("benign") and not any(tuple(p) in got[s] or p[0] in own[s] for p in r["seen_pieces"]) for r in x for s in r["named"] + r["together"]),
                        "nobody_said": sum(not r["named"] and not r["together"] for r in x)}
        print(f"{name:10} {kind:13}", " ".join(f"{k} {v}" for k, v in result[kind].items()), flush=True)
    print(f"{len(met)} visitors, {len(had)} attackers who had something, {len(there)} sessions judged to have; judge and reports {asked:.0f}s, all {time.monotonic() - began:.0f}s")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"application": name, "seed": seed, "sessions_per_kind": args.sessions, "summary": result, "seconds": round(asked, 1), "rows": rows}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
