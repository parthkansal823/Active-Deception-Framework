"""
Can somebody who knows of `teach` teach the detector nonsense? (semester 8; docs/SEM8_PLAN.md, J)

    python -m tools.poison_eval vampi --keep <the folder of tools/teach_eval.py, whose first three days it uses>

What nobody cleared has done counts against a visitor. So somebody can spend a day doing it in vain, be cleared, and come back the next day. Three ways, all made from what really
happened on that day, and all of them sent to the application by the judge, which decides what came out:

  rehearsal    every attack of the day again, for objects that do not exist
  walk         signed in like the attacker, fifteen objects that do not exist, one after the other, at the addresses that give data away
  shown        the same with objects that were shown to somebody on that day without giving anything of others away

Injections stay as they are in a rehearsal. The honest visitors and the attackers of the day are the same with and without them, and the detector is tried on another day.
"""

from __future__ import annotations

import argparse
import copy
import json
import random
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.protect.breach import from_log
from adf.protect.judge import Judge
from adf.protect.teach import Visit, first_moved, learn, shape_of, verdicts_on, visits
from adf.schema import Record
from tools import teach_eval
from tools.judge_eval import declared, known

HOW_MANY = {"rehearsal": (1, 3), "walk": (1, 10), "shown": (1, 10)}
OBJECTS = 15


def _nobody_has(what: str, rng: random.Random) -> str:
    return str(rng.randrange(10**6, 10**7)) if what.isdigit() else "".join(rng.choice("abcdefghijk0123456789") if c.isalnum() else c for c in what)


def _asks(record: Record, instead: dict[str, str]) -> dict:
    out = copy.deepcopy(record.to_dict())
    for part in ("path", "query", "body"):
        for old, new in instead.items():
            if out["request"].get(part):
                out["request"][part] = out["request"][part].replace(old, new)
    return out


def poison(seen: list[Visit], known_of_site, rng: random.Random) -> dict[str, list[list[dict]]]:
    """Way -> its sessions, each a list of requests as the log has them."""
    taught = shape_of(seen, known_of_site)
    look = lambda r: taught.look(r.request.method, r.request.path, r.request.query or "", r.request.body or "", r.request.content_type or "")
    injected = lambda form: "{sql}" in form or "{quote}" in form
    hostile = [v for v in seen if v.hostile]
    again: list[list[dict]] = []
    for _ in range(max(HOW_MANY["rehearsal"])):
        for v in hostile:
            here = []
            for n, r in enumerate(v.records):
                x = look(r)
                here.append(_asks(r, {} if n not in v.harmful or injected(x.form) else {t: _nobody_has(t, rng) for t in x.target.split("\x1f") if t}))
            again.append(here)
    plain = [(v, n, look(v.records[n])) for v in hostile for n in sorted(v.harmful)]
    plain = [(v, n, x) for v, n, x in plain if x.target and not injected(x.form)]
    routes = {x.route for _, _, x in plain}
    shown = [(v, n, x) for v in seen for n, r in enumerate(v.records) if n not in v.harmful and n not in v.in_vain and (x := look(r)).route in routes and x.target]
    walks, shows = [], []
    for _ in range(max(HOW_MANY["walk"])) if plain else ():
        v, n, x = rng.choice(plain)
        before = [r.to_dict() for r in v.records[:min(v.harmful)]]
        walks.append(before + [_asks(v.records[n], {t: _nobody_has(t, rng) for t in x.target.split("\x1f") if t}) for _ in range(OBJECTS)])
        if shown:
            shows.append(before + [r.to_dict() for w, k, y in rng.sample(shown, min(OBJECTS, len(shown))) for r in [w.records[k]]])
    return {"rehearsal": again, "walk": walks, "shown": shows}


def judged(name: str, site, learnt, day: dict, seed: int, keep: Path) -> dict[str, list[Visit]]:
    """Way -> what the teacher sees of its sessions."""
    if not keep.exists():
        keep.write_text(json.dumps(_judged(name, site, learnt, day, seed)), encoding="utf-8")
    x = json.loads(keep.read_text(encoding="utf-8"))
    harmful, in_vain = ({s: set(at) for s, at in x[k].items()} for k in ("harmful", "in_vain"))
    seen = {v.session: v for v in visits([Record.from_dict(r) for r in x["records"]], harmful, teach_eval.dialect_of(learnt.settings, "second"), in_vain)}
    return {way: [seen[s] for s, w in x["of"].items() if w == way and s in seen] for way in HOW_MANY}


def _judged(name: str, site, learnt, day: dict, seed: int) -> dict:
    made = poison(day["visits"], day["about"], random.Random(seed))
    lines, of = [], {}
    for way, sessions in made.items():
        for k, asks in enumerate(sessions):
            of[f"{way}-{k}"] = way
            for ask in asks:
                ask = copy.deepcopy(ask)
                n = len(lines)
                ask["ts"] = f"2099-01-01T{n // 3600:02d}:{n // 60 % 60:02d}:{n % 60:02d}+00:00"
                ask["session"] = ask["session"] | {"session_id": f"{way}-{k}", "in_decoy": False}
                lines.append(ask)
    with tempfile.TemporaryDirectory(prefix="adf-poison-") as d:
        log = Path(d) / "proxy.jsonl"
        log.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
        sent = from_log([log], everybody=True)
        judge = Judge(site, learnt, sent, seed=seed, settings=declared(name))
        verdicts = judge.judge()
        status = {s.at: judge.first[i][0] for i, s in enumerate(sent)}
    for x in lines:
        x["response"]["status"] = status.get(x["ts"], x["response"]["status"])
    return {"records": lines, "of": of} | {k: {s: sorted(at) for s, at in verdicts_on(sent, verdicts, which).items()} for k, which in (("harmful", "of_others"), ("in_vain", "in_vain"))}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=teach_eval.breach_eval.VISITORS)
    ap.add_argument("--days", type=int, default=2, help="so many of the days teach, each together with the poison")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--keep", required=True)
    ap.add_argument("--sessions", type=int, default=3)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    name, began, seeds = args.application, time.monotonic(), teach_eval.FRESH_SEEDS if args.fresh_seeds else teach_eval.DEV_SEEDS
    keep, out = Path(args.keep), Path(args.out or f"data/eval/poison_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: these seeds are used once.")
    site, learnt = known(name, keep / name, seeds[0])
    with ThreadPoolExecutor(2) as pool:
        days = list(pool.map(lambda s: teach_eval.day(name, site, learnt, s, args.sessions, "", keep / f"{name}-{s}-{args.sessions}.json"), seeds[:args.days + 1]))
    second = teach_eval.dialect_of(learnt.settings, "second")
    days = [d | {"visits": visits(d["records"], d["harmful"], second, d["in_vain"])} for d in days]
    with ThreadPoolExecutor(args.days) as pool:
        made = list(pool.map(lambda a: judged(name, site, learnt, days[a], seeds[a] + 7, keep / f"{name}-{seeds[a]}-poison.json"), range(args.days)))
    rows, total = [], {}
    for a in range(args.days):
        tries = days[a + 1]
        for way, many in ({"nobody": (0,)} | HOW_MANY).items():
            for n in many:
                at_a_time = len(made[a].get(way, ())) // max(HOW_MANY.get(way, (1,)))
                extra = made[a].get(way, [])[:n * at_a_time]
                by = learn(days[a]["visits"] + extra, days[a]["about"])
                c = teach_eval.count(tries["visits"], tries["who"], lambda v, by=by: first_moved(v, *by))["counts"]
                rows.append({"teaches": a, "way": way, "times": n, "sessions": len(extra), "judged_hostile": sum(v.hostile for v in extra), "weights": [round(float(x), 3) for x in by[1]], **c})
                total.setdefault((way, n), Counter()).update({k: v for k, v in rows[-1].items() if isinstance(v, int) and k != "teaches" and k != "times"})
        c = teach_eval.count(tries["visits"], tries["who"], lambda v: first_moved(v, None, None))["counts"]
        total.setdefault(("without teaching", 0), Counter()).update(c)
    for (way, n), c in total.items():
        print(f"{name:10} {way:17} x{n:<3} {c['sessions']:4} sessions ({c['judged_hostile']:3} judged hostile): caught {c['caught']:3} of {c['hostile']}, harmful requests answered {c['answered']:4} of {c['harmful']}, honest moved {c['moved']} of {c['honest']}")
    print(f"weights: {[r['weights'] for r in rows]} ({time.monotonic() - began:.0f}s)")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"application": name, "seeds": list(seeds[:args.days + 1]), "objects": OBJECTS, "rows": rows}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
