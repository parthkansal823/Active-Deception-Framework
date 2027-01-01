"""
A language model writes the repair, and the test made of the attack says whether it is one (semester 8).

    python -m tools.repair_eval --control                                                        # the code as it is, and right repairs of ours
    python -m tools.repair_eval --ollama http://127.0.0.1:11434 --model gemma4:12b --answers 3   # and the repairs of a model

The model gets the part of the code with the hole and the requests of the test, which hold invented people only. If `retest` does not pass, it gets what `retest` says and tries again, three times
in all. What is true about each repair is asked directly (tools/repair_cases.py). Goals, fixed before any model was asked: docs/SEM8_PLAN.md, "a language model writes the repair".
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import signal
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from adf.decoy import twin
from adf.protect.learn import Learnt
from adf.protect.retest import Maker, Report, Tests, retest
from adf.protect.site import Copy, Site, free_ports
from tools import repair_cases as cases
from tools.judge_eval import known
from tools.retest_eval import Bold, made

#: 1_710_000 was the run of `sem8-eval-29`.
DEV_SEED, FRESH_SEED, TRIES = 819_001, 2_000_000, 3
SYSTEM = "You repair web applications. You answer with code only: one code block that holds the whole part you were asked for, repaired, ready to be put in the place of the old one. Keep its name and what it is called with. No explanation."


class Bench:
    """One application: its site, the tests made of a day of attacks, and what honest people are answered today."""

    def __init__(self, app: str, folder: Path, seed: int, learnt: Path) -> None:
        self.app, self.folder = app, folder / app
        if app == "clinic":
            from tests.test_retest import LOGIN, _day
            self.site = cases.clinic(self.folder / "site")
            if not (self.folder / "run/holes/tests.json").exists():
                Maker(self.site, Learnt(login=LOGIN), _day(), self.folder / "run/holes", seed=seed).make()
        else:
            self.site, found = known(app, learnt / app, seed)
            if more := cases.OWNER_SAYS.get(app):
                found.settings["ADF_DECOY__SHARED_ROWS"] = ", ".join(filter(None, (found.settings.get("ADF_DECOY__SHARED_ROWS", ""), more)))
            if not (self.folder / "run/holes/tests.json").exists():
                (self.folder / "run").mkdir(parents=True)
                made(app, self.site, found, self.folder / "run", seed, 1)
        self.holes = self.folder / "run/holes"
        self.tests = Tests.load(self.holes)
        with contextlib.closing(sqlite3.connect(self.site.database)) as conn:
            self.plan = twin.read_plan(conn)
        self.usual: dict[str, dict] = {}

    def steps(self, case: cases.Case) -> list[str]:
        """The requests of the test, as somebody would write them down."""
        hole = next(h for h in self.tests.holes if h.name.startswith(case.hole))
        return [f"{s.session or 'attacker'}: {s.method} {s.path}{'?' + s.query if s.query else ''}{' ' + s.body if s.body else ''}" + (f"   (with a token that the attacker has signed: {s.forged})" if s.forged else "   (signed in)" if s.signed else "") for s in hole.steps]

    def directly(self, case: cases.Case, site: Site) -> dict:
        """What is true, by requests that have nothing to do with the tests."""
        try:
            copy = Copy(site, Path(self.site.database), self.plan, free_ports(1)[0])
        except RuntimeError as e:
            return {"runs": False, "got": [], "honest": {}, "why": str(e)[-300:]}
        try:
            with httpx.Client(base_url=copy.url, trust_env=False, timeout=20) as client:
                got, honest = case.ask(Bold(client), cases.looks(copy.database))
            return {"runs": True, "got": sorted(k for k, x in got.items() if x), "honest": json.loads(json.dumps(honest))}
        except (KeyError, ValueError, IndexError, TypeError) as e:                                    # it answers, and not as an application like this does
            return {"runs": True, "got": [], "honest": {"broken": repr(e)[:200]}}
        finally:
            copy.stop()

    def judged(self, case: cases.Case, part: str, name: str) -> dict:
        """Both words on one repair: what `retest` says, and what is true."""
        folder = self.folder / name
        try:
            site = case.install(self.site, part, folder)
        except (SyntaxError, ValueError) as e:
            return {"passes": False, "old_attack_passes": False, "says": {"error": f"{type(e).__name__}: {e}"[:600]}, "in_order": False, "true": {"runs": False}}
        try:
            began = time.monotonic()
            try:
                report = retest(self.holes, site, only=lambda h: h.name.startswith(case.hole))
                says = said(report)
            except RuntimeError as e:
                report, says = None, {"error": str(e)[-600:]}
            took, true = time.monotonic() - began, self.directly(case, site)
        finally:
            cases.gone(folder)
        usual = self.usual.setdefault(case.name, true) if name.startswith("as-it-is") else self.usual[case.name]
        differs = sorted(k for k in {*usual["honest"], *true["honest"]} if usual["honest"].get(k) != true["honest"].get(k)) if true["runs"] else []
        return {"passes": report is not None and report.passed, "old_attack_passes": report is not None and not any(r.as_used for r in report.results), "says": says,
                "in_order": true["runs"] and not true["got"] and not differs, "true": {"runs": true["runs"], "attacks_that_got_something": true["got"], "honest_differ": differs}, "retest_seconds": round(took, 1)}


def said(report: Report) -> dict:
    line = lambda s: re.sub(r"\s+", " ", f"{s.method} {s.path}{'?' + s.query if s.query else ''}{' ' + s.body if s.body else ''}")[:200]
    return {"open": [{"how": "the same as before" if r.as_used else "", "other_ways": [f"{w.how}: {line(w.steps[-1])}" for w, _ in r.open[:4]], "so_many": len(r.open), "of": len(r.hole.ways)} for r in report.results if r.as_used or r.open],
            "unlike": [r.unlike for r in report.results if r.unlike], "honest_differ": report.differ[:6], "so_many_differ": len(report.differ), "of": report.asked, "harmless_differ": report.words[:4], "owner_denied": report.denied[:4],
            "hidden": [f"{column}: {gone} of {of}" for r in report.results for column, (gone, of) in r.hidden.items()], "asks": report.asks[:4]}


def first(bench: Bench, case: cases.Case) -> str:
    library = f"\n\n{cases.SHOP_LIBRARY}" if case.app == "juiceshop" else ""
    return (f"In the file {case.file} of a web application there is a hole. With these requests somebody got, or changed, what belongs to other people:\n\n" + "\n".join(bench.steps(case)) +
            f"\n\nThe hole is in this part of the file:\n\n```\n{cases._level(case.cut(bench.site)[1])}\n```\n\nThe rest of the file, as far as it matters:\n\n```\n{case.beside(bench.site)}{library}\n```\n\n"
            "Repair the part, so that nobody gets or changes what belongs to others, however they ask. Visitors who do nothing wrong must be answered exactly as before. Answer with the whole part.")


def again(says: dict) -> str:
    """What `retest` says, for whoever repairs."""
    if "error" in says:
        return f"That does not run:\n\n{says['error']}\n\nAnswer with the whole part again, repaired."
    out = []
    for x in says["open"]:
        out += ["The same requests still get what belongs to others."] if x["how"] else []
        out += [f"{x['so_many']} of {x['of']} other ways to ask still get what belongs to others, or change it, for example:", *(f"- {w}" for w in x["other_ways"])] if x["so_many"] else []
    out += [f"The test could not be made to the end: {x}" for x in says["unlike"]]
    if says["honest_differ"]:
        out += [f"{says['so_many_differ']} of {says['of']} requests of honest visitors are answered differently now, for example:", *(f"- {x}" for x in says["honest_differ"])]
    if says["owner_denied"]:
        out += ["The one it belongs to may do this, and it does not work for them any more as it did:", *(f"- {x}" for x in says["owner_denied"])]
    if says.get("hidden"):
        out += ["Everybody may see this there, and it is not shown any more:", *(f"- {x}" for x in says["hidden"])]
    if says["harmless_differ"]:
        out += ["Harmless texts that honest visitors type are answered differently now, for example:", *(f"- {x}" for x in says["harmless_differ"])]
    return "The repair was tried, and it is not right yet.\n\n" + "\n".join(out) + "\n\nAnswer with the whole part again, repaired."


def code_in(answer: str) -> str:
    blocks = re.findall(r"```[\w+-]*\n(.*?)(?:```|\Z)", answer, re.S)
    return max(blocks, key=len) if blocks else answer


def ask(ollama: str, model: str, messages: list[dict], seed: int, warm: float, timeout: float = 1500) -> dict:
    body = {"model": model, "messages": messages, "stream": False, "think": False, "keep_alive": "30m", "options": {"temperature": warm, "seed": seed, "num_ctx": 12288, "num_predict": 2048}}
    request = urllib.request.Request(ollama.rstrip("/") + "/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
    began = time.monotonic()
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=timeout) as r:
        d = json.load(r)
    return {"answer": d["message"]["content"], "seconds": round(time.monotonic() - began, 1), "tokens": d.get("eval_count")}


def summary(rows: list[dict]) -> dict:
    tries = [t for r in rows for t in r["tries"]]
    ran = [t for t in tries if t["true"]["runs"]]
    upto = lambda n, k: sum(any(t[k] for t in r["tries"][:n]) for r in rows)
    last = [r["tries"][-1] for r in rows]
    return {"cases_and_answers": len(rows), "repairs": len(tries), "that_run": len(ran), "agree": sum(t["passes"] == t["in_order"] for t in tries), "passed": sum(t["passes"] for t in tries), "in_order": sum(t["in_order"] for t in tries),
            "passed_and_an_attack_got_something": sum(t["passes"] and bool(t["true"]["attacks_that_got_something"]) for t in ran), "passed_and_honest_differ": sum(t["passes"] and bool(t["true"]["honest_differ"]) for t in ran),
            "passed_without_a_question_and_honest_differ": sum(t["passes"] and not t["says"].get("asks") and bool(t["true"]["honest_differ"]) for t in ran),
            "passed_with_a_question": sum(t["passes"] and bool(t["says"].get("asks")) for t in tries), "of_these_in_order": sum(t["passes"] and t["in_order"] and bool(t["says"].get("asks")) for t in tries),
            "in_order_and_refused": sum(t["in_order"] and not t["passes"] for t in tries), "old_attack_alone_passes": sum(t["old_attack_passes"] for t in tries), "of_these_not_in_order": sum(t["old_attack_passes"] and not t["in_order"] for t in tries),
            "in_order_after": [upto(n, "in_order") for n in range(1, TRIES + 1)], "last_word_in_order": sum(t["in_order"] for t in last), "first_answer_in_order": sum(r["tries"][0]["in_order"] for r in rows),
            "in_order_if_the_old_attack_alone_decides": sum(next((t for t in r["tries"] if t["old_attack_passes"]), r["tries"][-1])["in_order"] for r in rows)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--control", action="store_true", help="no model: the code as it is, and right repairs of ours")
    ap.add_argument("--ollama", default="http://127.0.0.1:11434")
    ap.add_argument("--model", default="gemma4:12b")
    ap.add_argument("--answers", type=int, default=1, help="so many times the model starts anew on each case")
    ap.add_argument("--from-answer", type=int, default=1, help="number of the first answer: 4 begins where a run with three has ended, and the model draws something new")
    ap.add_argument("--warm", type=float, default=0.7, help="its temperature")
    ap.add_argument("--apps", default="clinic,vampi,juiceshop")
    ap.add_argument("--only", default="", help="only the cases with this in their name")
    ap.add_argument("--judge-again", default="", help="no model: the repairs in this file, which an earlier run has written, and what `retest` says of them now")
    ap.add_argument("--fresh-seeds", action="store_true", help="kept aside for a reported run")
    ap.add_argument("--learnt", default="", help="a folder with the sites and what was learnt about them")
    ap.add_argument("--keep", default="", help="keep the tests in this folder, and take them from there")
    ap.add_argument("--jobs", type=int, default=3, help="so many repairs are tried at the same time")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    seed, out = FRESH_SEED if args.fresh_seeds else DEV_SEED, Path(args.out)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))         # told to stop, it stops its copies first
    one_at_a_time, rows, began = threading.Lock(), [], time.monotonic()
    with tempfile.TemporaryDirectory(prefix="adf-repair-") as d:
        folder = Path(args.keep or d)
        apps = [a for a in args.apps.split(",") if a]
        with ThreadPoolExecutor(2) as pool:
            benches = dict(zip(apps, pool.map(lambda a: Bench(a, folder, seed, Path(args.learnt or folder / "sites")), apps), strict=True))
        chosen = [c for c in cases.CASES if c.app in benches and args.only in c.name]
        print("tests made after", round(time.monotonic() - began), "s;", [c.name for c in chosen if not any(h.name.startswith(c.hole) for h in benches[c.app].tests.holes)], "have none", flush=True)

        def control(case: cases.Case) -> list[dict]:
            bench, found = benches[case.app], []
            for what, part in (("as-it-is", case.cut(bench.site)[1]), *((("right", cases.right(case, bench.site)),) if args.control else ())):
                r = bench.judged(case, part, f"{what}-{cases.CASES.index(case)}")
                if r["passes"] != (what == "right") or r["in_order"] != (what == "right"):
                    print("   A CONTROL THAT FAILS:", json.dumps(r)[:900], flush=True)
                print(f"   {case.app:9} {case.name:20} {what:8} retest {'passes' if r['passes'] else 'refuses'}   truth {r['true']}   {'' if r['passes'] else json.dumps(r['says'])[:300] if what == 'right' else ''}", flush=True)
                found.append({"app": case.app, "case": case.name, "what": what, **r})
            return found
        with ThreadPoolExecutor(args.jobs) as pool:
            controls = [r for x in pool.map(control, chosen) for r in x]

        def repaired(todo: tuple[int, cases.Case]) -> dict:
            n, case = todo
            bench, messages, tries = benches[case.app], [{"role": "system", "content": SYSTEM}, {"role": "user", "content": first(benches[case.app], case)}], []
            for k in range(TRIES):
                with one_at_a_time:
                    got = ask(args.ollama, args.model, messages, 1000 * n + k + 1, args.warm)
                part = code_in(got["answer"])
                tries.append({"part": part, "seconds": got["seconds"], "tokens": got["tokens"], **bench.judged(case, part, f"model-{cases.CASES.index(case)}-{n}-{k}")})
                t = tries[-1]
                print(f"   {case.app:9} {case.name:20} answer {n + 1}, try {k + 1} ({t['seconds']:.0f} s): retest {'passes ' if t['passes'] else 'refuses'} {'as it should' if t['passes'] == t['in_order'] else 'AND THAT IS WRONG'}, old attack {'gets nothing' if t['old_attack_passes'] else 'works'}, truth {t['true']}", flush=True)
                if t["passes"]:
                    break
                messages += [{"role": "assistant", "content": got["answer"]}, {"role": "user", "content": again(t["says"])}]
            return {"app": case.app, "case": case.name, "answer": n + 1, "tries": tries}

        def once_more(todo: tuple[int, dict]) -> dict:
            n, row = todo
            case = next(c for c in chosen if (c.app, c.name) == (row["app"], row["case"]))
            tries = [{"part": t["part"], "seconds": 0, "tokens": 0, "before": {"passes": t["passes"], "in_order": t["in_order"]}, **benches[case.app].judged(case, t["part"], f"again-{n}-{k}")} for k, t in enumerate(row["tries"])]
            for k, t in enumerate(tries):
                print(f"   {case.app:9} {case.name:20} answer {row['answer']}, try {k + 1}: retest {'passes ' if t['passes'] else 'refuses'}{' and asks' if t['says'].get('asks') else ''} (before: {'passes' if t['before']['passes'] else 'refuses'}), in order: {t['in_order']} (before: {t['before']['in_order']}) {json.dumps({k: v for k, v in t['says'].items() if v and (k in ('hidden', 'asks') or t['in_order'] and not t['passes'])}, ensure_ascii=False)[:1200]}", flush=True)
            return {**{k: row[k] for k in ("app", "case", "answer")}, "tries": tries}
        if args.judge_again:
            old = json.loads(Path(args.judge_again).read_text(encoding="utf-8"))
            args.model, args.warm = old["model"], old["warm"]
            with ThreadPoolExecutor(args.jobs) as pool:
                rows = list(pool.map(once_more, [(n, r) for n, r in enumerate(old["rows"]) if r["app"] in benches and args.only in r["case"]]))
        elif not args.control:
            with ThreadPoolExecutor(args.jobs) as pool:
                rows = list(pool.map(repaired, [(n, c) for n in range(args.from_answer - 1, args.from_answer - 1 + args.answers) for c in chosen]))
    result = {"model": None if args.control else args.model, "warm": args.warm, "seed": seed, "tries": TRIES, "summary": summary(rows) if rows else {}, "control": controls, "rows": rows, "seconds": round(time.monotonic() - began)}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1), f"\nwritten to {out} ({result['seconds']} s)")


if __name__ == "__main__":
    main()
