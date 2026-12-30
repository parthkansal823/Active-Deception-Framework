"""
Settings nobody wrote, judged by the tests that were made for those written by hand (docs/SEM8_PLAN.md, "a real application, and settings that nobody writes").

    MEMOS_BIN=... python -m tools.protect_eval memos
    VAMPI_DIR=... VAMPI_PYTHON=... python -m tools.protect_eval vampi
    JUICESHOP_DIR=... python -m tools.protect_eval juiceshop

`adf.protect` gets what any owner would give it: the command that starts the application, and its database. Then the application's own evaluation runs twice:
with no question answered, and with the answers below. They are what the hand-written settings declare to be public, no more.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.protect.check import Trial
from adf.protect.learn import Learner, Learnt
from adf.protect.site import Site

DEV_SEED, FRESH_SEED = 900_000, 1_210_000
#: What a question of `adf.protect` is about -> yes. Everything else is no.
ANSWERS = {
    "memos": ("user.nickname", "user.username"),
    "vampi": ("users.username", "users.email@/users/v1", "users.email@/users/v1/{id}", "books.book_title"),
    "juiceshop": ("Feedbacks.comment", "Memories.caption@/rest/memories", "Memories.imagePath@/rest/memories", "Users.username@/rest/memories", "@/", "@/api/Challenges",
                  "@/api/Hints", "@/rest/admin/application-configuration", "Users.email@/rest/products/{id}/reviews"),
}


def _memos(folder: Path) -> Site:
    from tools import memos_stack as m
    with m.copies(folder, 27900):
        pass
    return Site(f"{Path(os.environ['MEMOS_BIN']).absolute()} --mode prod --port {{port}} --data {{data}}", str(folder / "source.sqlite"), inside="memos_prod.db")


def _vampi(folder: Path) -> Site:
    from tools import vampi_stack as v
    with v.copies(folder, 26900):
        pass
    python = Path(os.environ["VAMPI_PYTHON"]).absolute()
    return Site(f"""{python} -c "from config import vuln_app; vuln_app.run(host='127.0.0.1', port={{port}}, debug=False)" """, str(folder / "source.sqlite"),
                folder=str(Path(os.environ["VAMPI_DIR"]).absolute()), inside=v.DATABASE)


def _juiceshop(folder: Path) -> Site:
    from tools import twin_stack as t
    with t.two_copies(folder, 24900, name="adf-protect-eval"):
        pass
    root = Path(os.environ["JUICESHOP_DIR"]).absolute()
    lib = root / "usr/lib/x86_64-linux-gnu"
    return Site(f"{lib / 'ld-linux-x86-64.so.2'} --library-path {lib} {root / t.NODE} build/app.js", str(folder / "source.sqlite"), folder=str(root / "juice-shop"), inside=t.DATABASE)


SITES = {"memos": (_memos, "tools.own_view_memos"), "vampi": (_vampi, "tools.own_view_vampi"), "juiceshop": (_juiceshop, "tools.own_view_eval")}


def answered_yes(name: str, rule: str) -> bool:
    return all(any(r == a or a.startswith("@") and r.endswith(a) for a in ANSWERS[name]) for r in rule.split(", "))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=SITES)
    ap.add_argument("--sessions", type=int, default=4, help="per kind of visitor")
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--port", type=int, default=0, help="of the evaluation; the default is its own")
    ap.add_argument("--learn-only", action="store_true")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run; use them once")
    ap.add_argument("--out", default="data/eval", help="folder")
    args = ap.parse_args()
    make, evaluation = SITES[args.application]
    seed = FRESH_SEED if args.fresh_seeds else DEV_SEED
    random.seed(seed)
    out, started = Path(args.out), time.monotonic()
    if args.fresh_seeds and (there := sorted(out.glob(f"protect_{args.application}_*.json"))):
        raise SystemExit(f"{there[0]} exists: the reported run is made once.")
    with tempfile.TemporaryDirectory(prefix="adf-protect-eval-") as d:
        (Path(d) / "s").mkdir()
        site = make(Path(d) / "s")
        began = time.monotonic()
        learnt = Learner(site, seed=seed + 1).learn()
        took = time.monotonic() - began
        jobs, tried = {}, {}
        with ThreadPoolExecutor(2) as pool:
            for how in ("unanswered", "answered"):
                folder = Path(d) / how
                folder.mkdir()
                for q in learnt.open_questions:
                    q.yes = how == "answered" and answered_yes(args.application, q.rule)
                learnt.save(folder / "learnt.json")
                jobs[how] = pool.submit(Trial(site, Learnt.load(folder / "learnt.json"), seed=seed + 2).run)
        for how, job in jobs.items():
            report = job.result()
            tried[how] = {"passed": report.passed, **vars(report)}
            print(how, *report.lines()[:16], sep="\n  ", flush=True)
        saved = {k: v for k, v in vars(learnt).items() if k not in ("questions", "pages")}
        result = {"application": args.application, "seed": seed, "seconds_to_learn": round(took, 1), "addresses": len(learnt.pages), **saved,
                  "questions": [vars(q) | {"yes": answered_yes(args.application, q.rule)} for q in learnt.open_questions], "settled": [vars(q) for q in learnt.questions if q.settled], "trial": tried}
        ready = Path(d) / "ready"               # all of it or nothing: a run that was interrupted can be made again
        ready.mkdir()
        (ready / f"protect_{args.application}_learnt.json").write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"learnt in {took:.0f}s, {len(learnt.open_questions)} questions, {sum(q['yes'] for q in result['questions'])} answered with yes ({time.monotonic() - started:.0f}s)", flush=True)
        for how in () if args.learn_only else ("unanswered", "answered"):
            to = ready / f"protect_{args.application}_{how}.json"
            subprocess.run([sys.executable, "-m", evaluation, "--sessions", str(args.sessions), "--shards", str(args.shards), "--learnt", str(Path(d) / how), "--out", str(to),
                            *(["--fresh-seeds"] if args.fresh_seeds else []), *(["--port", str(args.port)] if args.port else [])], check=True, stdout=sys.stderr)
        for made in sorted(ready.iterdir()):
            shutil.copy(made, out / made.name)
            print("wrote", out / made.name, flush=True)


if __name__ == "__main__":
    main()
