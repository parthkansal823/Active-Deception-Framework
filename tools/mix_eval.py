"""
Values that several people share, handed round (`learn --mix`, adf/decoy/mixed.py): do they still say what is true of somebody, and does an honest visitor notice?

    python -m tools.mix_eval clinic                              # the demonstration's clinic, with other patients and illnesses each time
    VAMPI_DIR=... VAMPI_PYTHON=... python -m tools.mix_eval vampi         (memos, juiceshop: as in tools/protect_eval.py)

The clinic: for each seed a new database, learnt without questions, then the trial of adf/protect/check.py without and with `--mix`. In addition one patient opens the record of everybody else in both,
which says how often the illness beside an invented name is the real one. The three applications: what `--mix` chooses there by itself, and whether the trial is as good as before.
The goals were written down first (docs/SEM8_PLAN.md, "values that several people share").
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import random
import sqlite3
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.protect.check import Trial, shared
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.mix import choose
from adf.protect.site import Site
from demo import clinic
from tools import protect_eval

DEV_SEED, FRESH_SEED = 998_001, 1_650_000


def patients(path: Path, seed: int) -> Path:
    """The clinic with somebody else in it: how many there are, what they have, and how unevenly it is spread."""
    rng = random.Random(seed)
    clinic.fill(path)
    ills = rng.sample(clinic.ILL, rng.randint(3, len(clinic.ILL)))
    weights = [rng.random() ** 2 + 0.05 for _ in ills]
    with contextlib.closing(sqlite3.connect(path)) as conn:
        for (n,) in conn.execute("SELECT id FROM patients").fetchall():
            conn.execute("UPDATE patients SET diagnosis = ? WHERE id = ?", (rng.choices(ills, weights)[0], n))
        conn.execute("DELETE FROM patients WHERE id > ?", (rng.randint(15, 30),))
        conn.commit()
    return path


def beside(site: Site, learnt: Learnt, folder: Path, seed: int) -> list:
    """[rows with a shared illness, in how many the twin still says it, how many that would be if one guessed as often as each occurs]"""
    make_twin(Path(site.database), folder, seed, learnt.kinds())
    read = lambda name: dict(sqlite3.connect(folder / name).execute("SELECT id, diagnosis FROM patients"))
    real, shown = read("source.sqlite"), read("twin.sqlite")
    often = Counter({v: n for v, n in Counter(real.values()).items() if n > 1})
    rows = [k for k, v in real.items() if v in often]
    return [len(rows), sum(shown[k] == real[k] for k in rows), sum(often[real[k]] / often.total() for k in rows)]


def one(site: Site, learnt: Learnt, seed: int, folder: Path | None = None) -> dict:
    """`folder`: only for the clinic, whose tables are known here."""
    said: list[str] = []
    before = Trial(site, learnt, seed=seed).run()
    out = {"without": vars(before)}
    if folder:
        out["rows_without"] = beside(site, learnt, folder / "a", seed)
    out["mixed"] = choose(site, learnt, ["all"], seed=seed + 1, say=said.append)
    out["said"] = said
    after = Trial(site, learnt, seed=seed).run()
    out["with"] = vars(after)
    if folder:
        out["rows_with"] = beside(site, learnt, folder / "b", seed)
    return out


def _clinic(seed: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="adf-mix-eval-") as d:
        site = Site(f"{sys.executable} -B {Path(clinic.__file__)} {{port}} {{data}}", str(patients(Path(d) / "clinic.db", seed)))
        return {"seed": seed} | one(site, Learner(site, seed=seed, say=lambda *_: None).learn(), seed, Path(d))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("application", choices=["clinic", *protect_eval.SITES])
    ap.add_argument("--clinics", type=int, default=10)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside; use them once")
    ap.add_argument("--learnt", default="", help="a folder with the site and what was learnt on it, from an earlier run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    seed, name, began = FRESH_SEED if args.fresh_seeds else DEV_SEED, args.application, time.monotonic()
    out = Path(args.out or f"data/eval/mix_{name}{'' if args.fresh_seeds else '_dev'}.json")
    if args.fresh_seeds and out.exists():
        raise SystemExit(f"{out} exists: these seeds are used once.")
    if name == "clinic":
        with ThreadPoolExecutor(args.workers) as pool:
            runs = list(pool.map(_clinic, (seed + 10 * i for i in range(args.clinics))))
    else:
        with tempfile.TemporaryDirectory(prefix="adf-mix-eval-") as d:
            keep = Path(args.learnt or d) / name
            if not (keep / "learnt.json").exists():
                (keep / "s").mkdir(parents=True, exist_ok=True)
                site = protect_eval.SITES[name][0](keep / "s")
                learnt = Learner(site, seed=seed + 1).learn()
                for q in learnt.open_questions:
                    q.yes = protect_eval.answered_yes(name, q.rule)
                site.save(keep / "site.json"), learnt.save(keep / "learnt.json")
            site, learnt = Site.load(keep / "site.json"), Learnt.load(keep / "learnt.json")
            with contextlib.closing(sqlite3.connect(f"file:{site.database}?mode=ro", uri=True)) as conn:
                plan, _ = make_twin(Path(site.database), Path(d) / "t", seed, learnt.kinds())
                there = {c: len(n) for c, n in shared(conn, plan).items()}
            runs = [{"seed": seed, "shared": there} | one(site, learnt, seed)]
    total = {}
    for how in ("without", "with"):
        n, true, chance = map(sum, zip(*(r[f"rows_{how}"] for r in runs), strict=True)) if name == "clinic" else (0, 0, 0)
        total[how] = {"rows": n, "true": true, "by_chance": round(chance, 1), "asked": sum(r[how]["asked"] for r in runs), "same": sum(r[how]["same"] for r in runs),
                      "changed_without_need": sum(sum(r[how]["differs"].values()) for r in runs), "out": sum(r[how]["out"] for r in runs), "out_without": sum(r[how]["out_without"] for r in runs)}
        print(how, json.dumps(total[how]))
    if name == "clinic":
        w = total["with"]
        p = w["by_chance"] / w["rows"]
        print(f"above chance by {(w['true'] - w['by_chance']) / math.sqrt(w['rows'] * p * (1 - p)):.1f} standard deviations; mixed in {sum(r['mixed'] == ['patients.diagnosis'] for r in runs)} of {len(runs)}")
    else:
        print("shared:", runs[0]["shared"], "\n" + "\n".join(runs[0]["said"]))
    out.write_text(json.dumps({"application": name, "seed": seed, "seconds": round(time.monotonic() - began), "total": total, "runs": runs}, indent=1, ensure_ascii=False, default=sorted) + "\n", encoding="utf-8")
    print("wrote", out, f"({time.monotonic() - began:.0f}s)")


if __name__ == "__main__":
    main()
