"""
Does the judge name everybody who got somebody else's data, and nobody else? (semester 8)

    python -m tools.judge_eval vampi            # also memos, juiceshop

The visitors of the breach evaluation, all in one log, which the judge reads once. The truth is what each visitor's own client received (tools/breach_eval.py, `truth`), and the judge
sees none of it. Beside it: what the two detectors say to the same log, the first with its limits. Goals, fixed before the first run: docs/SEM8_PLAN.md, G.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import tempfile
import time
from pathlib import Path

from adf.config import costs
from adf.decoy import twin
from adf.meter import DualMeter
from adf.protect.breach import Investigation, from_log
from adf.protect.judge import Judge
from adf.protect.learn import Learner, Learnt
from adf.protect.site import Site
from adf.proxy.dialect import Dialect
from adf.proxy.proxy import METERS
from adf.schema import Record
from tools import breach_eval, memos_stack, protect_eval, twin_stack, vampi_stack

DEV_SEED, FRESH_SEED = 990_001, 1_440_000
#: Own view's list for each application, as it stood before the judge was written.
PAGES = {"vampi": vampi_stack, "memos": memos_stack, "juiceshop": twin_stack}


def declared(name: str) -> dict[str, str]:
    return next(v for v in vars(PAGES[name]).values() if isinstance(v, dict) and "ADF_DECOY__PUBLIC_PAGES" in v)


def known(name: str, folder: Path, seed: int) -> tuple[Site, Learnt]:
    """The site and what `learn` finds out about it, from the folder if it is there."""
    if not (folder / "learnt.json").exists():
        (folder / "s").mkdir(parents=True, exist_ok=True)
        site = protect_eval.SITES[name][0](folder / "s")
        learnt = Learner(site, seed=seed + 1).learn()
        for q in learnt.open_questions:
            q.yes = protect_eval.answered_yes(name, q.rule)
        site.save(folder / "site.json"), learnt.save(folder / "learnt.json")
    return Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")


def moved(logs: list[Path], settings: dict[str, str]) -> dict[str, set[str]]:
    """Detector -> the sessions it would have moved, had it read this log."""
    records = [Record.from_dict(json.loads(line)) for f in logs for line in f.read_text(encoding="utf-8").splitlines() if line.strip()]
    table, out = costs(), {}
    for which, path in METERS.items():
        meter = DualMeter.load(path)
        dialect = Dialect(settings.get("ADF_APPLICATION__LOGIN_PATH", ""), settings.get("ADF_APPLICATION__USERNAME_FIELD", "username"), names=True, within=which == "first", second=which == "second")
        measures, out[which] = {}, set()
        for r in records:
            vector = measures.setdefault(r.session.session_id, dialect.extractor()).observe(dialect.for_meter(r))
            p = meter.score(vector).malice
            if table.expected_cost("divert", p) < table.expected_cost("pass", p):
                out[which].add(r.session.session_id)
    return out


def cases_of(name: str, met: list[dict], logs: list[Path]) -> list[dict]:
    """The sessions for a judge that reads (tools/llm_judge.py): what was sent and how it was answered, and not who is an attacker."""
    records = sorted((Record.from_dict(json.loads(line)) for f in logs for line in f.read_text(encoding="utf-8").splitlines() if line.strip()), key=lambda r: r.ts)
    return [{"case": f"{name}-{i}", "application": name,
             "requests": [{"method": r.request.method, "path": r.request.path, "query": r.request.query, "body": r.request.body, "status": r.response.status, "bytes": r.response.bytes,
                           "signed_in": next((w for w in ("not signed in", "signed in") if w in r.run.notes), "")} for r in records if r.session.session_id in m["sids"]]} for i, m in enumerate(met)]


def truth_of(row: dict, site: Site, learnt: Learnt, logs: list[Path], seed: int, folder: Path) -> int:
    folder.mkdir()
    inv = Investigation(Site(**{**vars(site), "database": str(row["database"]), "inside": site.inside}), learnt, from_log(logs, row["sids"]), seed=seed, times=1)
    inv.folder = folder
    inv._read()
    return len(breach_eval.truth(row["answers"], inv, None if row["learned"] is None else row["learned"][0], row["database"], row["after"]))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=breach_eval.VISITORS)
    ap.add_argument("--sessions", type=int, default=2, help="per kind of visitor")
    ap.add_argument("--kinds", default="")
    ap.add_argument("--seed", type=int, default=DEV_SEED)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--learnt", default="", help="a folder to keep the site and what was learnt in, for the next run")
    ap.add_argument("--cases", default="", help="also write the sessions into this file, for tools/llm_judge.py")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed, name = FRESH_SEED if args.fresh_seeds else args.seed, args.application
    out = Path(args.out or f"data/eval/judge_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: the reported run is made once.")
    with tempfile.TemporaryDirectory(prefix="adf-judge-eval-") as d:
        site, learnt = known(name, Path(args.learnt or d) / name, seed)
        work = Path(d) / "work"
        work.mkdir()
        source = work / "before.sqlite"
        site.snapshot(source)
        with contextlib.closing(sqlite3.connect(source)) as conn:
            plan = twin.read_plan(conn, overrides=learnt.overrides)
        began = time.monotonic()
        met = breach_eval.sessions(name, site, plan, source, work, seed, args.sessions, args.kinds, learnt)
        traffic, logs = time.monotonic() - began, sorted(work.glob("proxy*.jsonl"))
        sent = from_log(logs, [s for r in met for s in r["sids"]])
        judge = Judge(Site(**{**vars(site), "database": str(source), "inside": site.inside}), learnt, sent, seed=seed + 100, settings=declared(name))
        verdicts = {v.session: v for v in judge.judge()}
        rows, by_detector = [], moved(logs, learnt.settings)
        if args.cases:
            with open(args.cases, "w", encoding="utf-8") as fh:
                fh.writelines(json.dumps(c, ensure_ascii=False) + "\n" for c in cases_of(name, met, logs))
        for i, r in enumerate(met):
            here = [verdicts[s] for s in dict.fromkeys(r["sids"]) if s in verdicts]
            got = truth_of(r, site, learnt, logs, seed + 200, Path(d) / f"truth{i}")
            asked = [s for s in sent if s.session in r["sids"]]
            own = {v.session: [s for s in asked if s.session == v.session] for v in here}
            first = min((asked.index(own[v.session][n]) for v in here for n in v.of_others[:1]), default=None)
            rows.append({"stream": r["stream"], "kind": r["kind"], "requests": len(asked), "truth": got, "hostile": any(v.hostile for v in here),
                         "moved": {which: not sids.isdisjoint(r["sids"]) for which, sids in by_detector.items()}, "first": None if first is None else first + 1,
                         "requests_named": sum(len(v.of_others) for v in here), "looked_up": max((v.people_looked_up for v in here), default=0), "unsure": sum(v.unsure for v in here),
                         "paths": [f"{own[v.session][n].method} {own[v.session][n].path}"[:90] for v in here for n in v.of_others[:4]]})
    for r in rows:
        print(f"{r['stream']:7}{r['kind']:22} requests {r['requests']:3} others {r['truth']:3} {'HOSTILE' if r['hostile'] else '-':8} first {r['first'] or '-':>3} named {r['requests_named']:3} looked up {r['looked_up']:3} "
              f"unsure {r['unsure']:2} detectors {'/'.join('x' if m else '-' for m in r['moved'].values())} {'' if r['stream'] == 'attack' else r['paths'] or ''}")
    attack, benign = ([r for r in rows if r["stream"] == s] for s in ("attack", "benign"))
    summary = {"attack_sessions": len(attack), "obtained_others_data": sum(r["truth"] > 0 for r in attack), "of_these_named": sum(r["hostile"] and r["truth"] > 0 for r in attack), "attacks_named": sum(r["hostile"] for r in attack),
               "honest_sessions": len(benign), "honest_named": sum(r["hostile"] for r in benign), "honest_named_kinds": sorted({r["kind"] for r in benign if r["hostile"]}),
               "moved_by_detector": {which: {"of_these": sum(r["moved"][which] and r["truth"] > 0 for r in attack), "honest": sum(r["moved"][which] for r in benign)} for which in METERS}, "requests": len(sent), "people": judge.people_there,
               "copies": judge.copies, "unlike_the_log": len(judge.unlike_the_log), "traffic_seconds": round(traffic, 1), "judge_seconds": round(judge.seconds, 1)}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"application": name, "seed": seed, "sessions_per_kind": args.sessions, "summary": summary, "rows": rows}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=1), f"\nwritten to {out}")


if __name__ == "__main__":
    main()
