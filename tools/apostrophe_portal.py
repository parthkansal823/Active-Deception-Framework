"""
An honest visitor of the portal looks for a colleague called O'Connell. When are they taken for an attacker?

The search really does answer with a database error, and the meter weighs one error against what a visitor has done before. An earlier
search with another word speaks for them strongly, pages alone do not (docs/SEM8_PLAN.md, section 8). Semester 7's honest visitors search
often and are never moved. Since 2026-12-30 the proxy can score such a name without its apostrophe (adf/proxy/names.py), and both are measured. The scripted run has no other kind, so this asks for it: sign in, read so many pages, search, read on. They pause between
two pages as the honest visitors of semester 7 do, because the meter looks at speed too; the same without pauses is reported beside it.

    python -m tools.apostrophe_portal                  # about a minute, development seeds
"""

from __future__ import annotations

import argparse
import json
import os
import random
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from tools.benign_traffic import APOSTROPHE_SEARCHES, HumanTiming
from tools.containment_eval import _records
from tools.timing_equivalence import Portal

#: Development seeds and the ones kept aside for the reported run.
DEV_SEED, FRESH_SEED = 870_000, 1_170_000
#: What they do before the search: so many pages, and whether an ordinary search is one of them.
BEFORE = {"0": (0, False), "2": (2, False), "5": (5, False), "5, one of them a search": (5, True)}
PAGES = ["/dashboard", "/directory", "/profile/1", "/files", "/profile/3", "/api/profile/4"]


def visit(port: int, pause: bool, kind: int, i: int, seed: int) -> None:
    before, searched = list(BEFORE.values())[kind]
    rng, timing = random.Random(f"{seed}:{before}:{i}"), HumanTiming(random.Random(f"{seed}:{before}:{i}:pauses"))
    pages = rng.sample(PAGES, before)
    if searched:
        pages[rng.randrange(before)] = f"/search?q={rng.choice(['policy', 'travel', 'budget'])}"
    rest = lambda: time.sleep(timing.think() if pause else 0)
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=20, trust_env=False, follow_redirects=True,
                      # a name of its own: visitors who arrive without a cookie are told apart by it
                      headers={"user-agent": f"Mozilla/5.0 (X11; Linux x86_64) Firefox/{kind + 100}.{i}",
                               "x-adf-session": f"kind{kind}-{i}"}) as c:
        Portal.begin(c)
        for page in pages:
            rest()
            c.get(page)
        rest()
        c.get("/search", params={"q": rng.choice(APOSTROPHE_SEARCHES)})
        rest()
        c.get("/dashboard")


def run(sessions: int, seed: int, port: int, pause: bool, names: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix="adf-apostrophe-") as d:
        with Portal.running(Path(d), port, ADF_APPLICATION__NAMES_WITH_APOSTROPHE=str(names).lower()):
            with ThreadPoolExecutor(12 if pause else 1) as pool:        # they mostly wait
                list(pool.map(lambda x: visit(port, pause, *x, seed), [(k, i) for i in range(sessions) for k in range(len(BEFORE))]))
            time.sleep(0.3)
            seen = {sid: any(r["decision"]["action"] == "divert" for r in recs)
                    for sid, recs in _records(Path(d) / "logs", "proxy").items() if sid and sid.startswith("kind")}
    if len(seen) != sessions * len(BEFORE):
        raise SystemExit(f"{len(seen)} sessions in the log, {sessions * len(BEFORE)} were made; nothing measured")
    return {name: f"{sum(m for sid, m in seen.items() if sid.startswith(f'kind{k}-'))}/{sessions}" for k, name in enumerate(BEFORE)}


def main() -> None:
    ap = argparse.ArgumentParser(description="Honest searches with an apostrophe on the portal: how many are moved?")
    ap.add_argument("--sessions", type=int, default=20, help="for each number of pages read before the search")
    ap.add_argument("--port", type=int, default=25300)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--out", default="data/eval/apostrophe_portal_dev.json")
    args = ap.parse_args()
    if args.fresh_seeds and os.path.exists(args.out):
        raise SystemExit(f"{args.out} exists: the reported run is made once.")
    seed = FRESH_SEED if args.fresh_seeds else DEV_SEED
    with ThreadPoolExecutor(4) as pool:
        jobs = {(names, pause): pool.submit(run, args.sessions, seed, args.port + 10 * (2 * names + pause), pause, names) for names in (False, True) for pause in (True, False)}
    got = {k: j.result() for k, j in jobs.items()}
    result = {"seed": seed, "sessions": args.sessions, "moved_by_pages_read_before_the_search": got[False, True], "the_same_without_pauses": got[False, False],
              "with_names": {"moved_by_pages_read_before_the_search": got[True, True], "the_same_without_pauses": got[True, False]}}
    Path(args.out).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
