"""
The guard was put up in the middle of the day. Is anybody blamed for real data who had only seen invented people? (semester 8; docs/SEM8_PLAN.md, K)

    python -m tools.trace_guard_eval vampi

The visitors of tools/breach_eval.py come twice: first on the bare application, then, with the data as they have left it, through what `serve` starts. All of it is one log. The files that are found:

    before      three people, real, from what the client of a visitor before the guard had received
    behind      three people, invented, from what the client of a visitor behind the guard had received
    blame       the real data of just the people and columns that the visitor behind the guard had seen invented
    of both     three people of one of the former and three of one of the latter

`blame` is the question here: nobody who came after may be named for it. "Without looking" is how `trace` was until 2026-12-30: it asked what a request obtains on the bare application, and not who had answered it.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import random
import sqlite3
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import httpx

from adf.decoy import twin
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.serve import protected
from adf.protect.site import Site
from adf.protect.trace import Known, look, remember, settle, there_for
from tools import breach_eval, protect_eval
from tools.trace_eval import readable, written

DEV_SEED, FRESH_SEED = 996_501, 1_660_000
#: So many files of each kind from every attacker.
EACH = 5


def invented_seen(met: dict, of: dict[str, list]) -> dict:
    """(person, column) -> invented value, for all that the client of a visitor behind the guard received and that is one person's."""
    text = "\n".join(twin.words_of(r) for r in met["answers"] if r.status_code < 400)
    text = "\n".join([text, breach_eval._opened(text), *(bytes.fromhex(h).decode("utf-8", "replace") for h in breach_eval._HEX.findall(text))])
    one = {v: tuple(whose[0]) for v, whose in of.items() if len(whose) == 1}
    return {one[v]: v for v in set(twin._any_of(one).findall(text))} if one else {}


def typed_by(met: dict) -> str:
    """Some scripts ask for the real thing beside the invented one, to compare two copies. Whoever types a value has not got it here."""
    out = []
    for r in met["answers"]:
        out.append(urllib.parse.unquote_plus(str(r.request.url)))
        with contextlib.suppress(httpx.RequestNotRead):         # a file somebody uploads is not kept
            out.append(r.request.content.decode("utf-8", "replace"))
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=1, help="per kind of visitor, before and after")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--learnt", default="", help="a folder with the site and what was learnt on it, from an earlier run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed, name, began = FRESH_SEED if args.fresh_seeds else DEV_SEED, args.application, time.monotonic()
    out = Path(args.out or f"data/eval/trace_guard_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: these seeds are used once.")
    with tempfile.TemporaryDirectory(prefix="adf-trace-guard-") as d:
        keep = Path(args.learnt or d) / name
        if not (keep / "learnt.json").exists():
            (keep / "s").mkdir(parents=True, exist_ok=True)
            site = protect_eval.SITES[name][0](keep / "s")
            learnt = Learner(site, seed=seed + 1).learn()
            for q in learnt.open_questions:
                q.yes = protect_eval.answered_yes(name, q.rule)
            site.save(keep / "site.json"), learnt.save(keep / "learnt.json")
        site, learnt = Site.load(keep / "site.json"), Learnt.load(keep / "learnt.json")
        first, second = Path(d) / "first", Path(d) / "second"
        first.mkdir(), second.mkdir()
        source = first / "before.sqlite"
        site.snapshot(source)
        with contextlib.closing(sqlite3.connect(source)) as conn:
            plan = twin.read_plan(conn, overrides=learnt.overrides)
        met = breach_eval.sessions(name, site, plan, source, first, seed, args.sessions, args.kinds, learnt)
        noon = met[-1]["after"]                                     # now the guard is put up, with the data as it is
        later_plan, _ = make_twin(noon, second / "twin", seed + 7, learnt.kinds())
        shown = remember(second, later_plan, seed + 7)

        def front(here):
            return protected(site, learnt.finish(), second / "twin", later_plan, real=here.url, live=str(here.database), logs=second)

        after = breach_eval.sessions(name, site, later_plan, noon, second, seed + 9, args.sessions, args.kinds, learnt, front=front)
        logs = [*sorted(first.glob("proxy*.jsonl")), *sorted(second.glob("proxy*.jsonl"))]
        label = {s: f"{part} {r['stream']} {r['kind']} {n}" for part, rows in (("bare", met), ("guarded", after)) for n, r in enumerate(rows) for s in r["sids"]}
        with ThreadPoolExecutor(3) as pool:
            got = [x for x, _ in pool.map(lambda x: readable(x[1], x[0], site, learnt, source, logs[:1]), enumerate(met))]
        of = json.loads(shown.read_text(encoding="utf-8"))["of"]
        saw = [invented_seen(r, of) for r in after]
        known = Known.on(site, learnt, seed=seed + 2)
        kinds = {f"{t.name}.{c}": k for t in plan.tables.values() for c, k in t.kinds.items()}
        real = {p: v for v, whose in known.of.items() for p in whose if len(whose) == 1}
        saw = [{p: v for p, v in x.items() if p not in real or str(real[p]) not in typed} for r, x in zip(after, saw, strict=True) for typed in [typed_by(r)]]
        text_only = lambda x: {p: v for p, v in x.items() if isinstance(v, str) and kinds.get(p[1]) != "path"}
        bare = {f"bare {r['stream']} {r['kind']} {n}": text_only(x) for n, (r, x) in enumerate(zip(met, got, strict=True)) if r["stream"] == "attack"}
        guarded = {f"guarded {r['stream']} {r['kind']} {n}": text_only(x) for n, (r, x) in enumerate(zip(after, saw, strict=True)) if r["stream"] == "attack"}
        bare, guarded = {s: x for s, x in bare.items() if x}, {s: x for s, x in guarded.items() if x}

        asked = time.monotonic()
        t = look("\n".join([*real.values(), *of]), known, shown=[shown])        # everything there is, real and invented: every visitor is needed
        there, _ = there_for(t, site, learnt, logs, known, seed=seed + 3, most=1000)
        asked = time.monotonic() - asked
        blind = [replace(v, guarded=None) for v in there]
        rng, rows = random.Random(seed + 4), []

        def some(x: dict, n: int = 3) -> dict:
            who = sorted({k for k, _ in x}, key=str)
            chosen = rng.sample(who, min(n, len(who)))
            return {p: v for p, v in x.items() if p[0] in chosen}

        def ask(kind: str, thieves: list[str], values: list[dict]) -> None:
            text = "\n".join(written(v, rng) for v in values)
            row = {"kind": kind, "of": thieves}
            for how, who in (("now", there), ("without_looking", blind)):
                t = look(text, known, shown=[shown])
                settle(t, [v for v in who if v.guarded is None or (t.invented if v.guarded else t.real)])
                named = [label[s.session] for s in (*t.suspects, *t.together)]
                row[how] = {"named": list(dict.fromkeys(named)), "real": len(t.real), "invented": len(t.invented), "nobody": len(t.nobody), "joined": len(t.joined), "nobody_had": sorted({c for _, c in t.nobody})}
            rows.append(row)

        for s, x in bare.items():
            for _ in range(EACH):
                ask("before", [s], [some(x)])
        for s, x in guarded.items():
            for _ in range(EACH):
                chosen = some(x)
                ask("behind", [s], [chosen])
                if same := {p: real[p] for p in chosen if p in real}:
                    ask("blame", [s], [same])
        for _ in range(EACH * min(len(bare), len(guarded))):
            a, b = rng.choice(sorted(bare)), rng.choice(sorted(guarded))
            ask("of both", [a, b], [some(bare[a]), some(guarded[b])])
    result = {}
    for kind in dict.fromkeys(r["kind"] for r in rows):
        x = [r for r in rows if r["kind"] == kind]
        wrong = {"before": "guarded", "blame": "guarded", "behind": "bare"}.get(kind)
        result[kind] = {"files": len(x)} | {how: {"thief_named": sum(set(r["of"]) <= set(r[how]["named"]) for r in x), "explained": sum(not r[how]["nobody"] for r in x), "names": sum(len(r[how]["named"]) for r in x),
                                                  "names_from_the_wrong_side": sum(n.startswith(wrong) for r in x for n in r[how]["named"]) if wrong else None,
                                                  "files_that_blame_somebody_behind": sum(any(n.startswith("guarded") for n in r[how]["named"]) for r in x)} for how in ("now", "without_looking")}
        print(f"{name:10} {kind:8} {len(x):4} files", "  ".join(f"{how}: " + " ".join(f"{k} {v}" for k, v in result[kind][how].items()) for how in ("now", "without_looking")), flush=True)
    print(f"{len(met)} + {len(after)} visitors, {len(bare)} + {len(guarded)} attackers who had something, {len(there)} sessions judged to have; judge and reports {asked:.0f}s, all {time.monotonic() - began:.0f}s")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"application": name, "seed": seed, "sessions_per_kind": args.sessions, "summary": result, "seconds": round(asked, 1), "rows": rows}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
