"""
The reported run of the second paper, all of it that needs no GPU, in one command (docs/SEM8_PLAN.md, section 5).

The kept-aside seeds can be used once. The first run, tagged `sem8-eval`, used up 910_000 to 1_020_000 and stopped in three steps, so this one
has others (docs/SEM8_PLAN.md, section 5). If a later repair touches some of the steps, their results are put aside, their seeds changed, and only
they are open again. The whole chain is rehearsed first, on development seeds and small:

    python -m tools.reported_run --rehearse       # a quarter of an hour on an otherwise idle machine; ends with the paper's tables and
                                                  # sentences, marked as drafts
    git tag sem8-eval-4
    python -m tools.reported_run --check          # says what is missing, runs nothing
    python -m tools.reported_run

It refuses to start unless the tag exists and the code is exactly the tagged code. A step that is done is not done again,
so an interrupted run can be continued. Every attempt, also a failed one, is written to `reported_run.json`
beside the results: whoever reads the numbers can see how often each step was started.

Needs JUICESHOP_DIR (tools/fetch_juiceshop.py) or Docker, VAMPI_DIR (tools/vampi_stack.py), MEMOS_BIN (tools/memos_stack.py), VIKUNJA_BIN (tools/stranger_eval.py)
and LIBINJECTION (tools/foreign_inputs.py).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

TAG = "sem8-eval-4"
#: What must not change between the tag and the run.
CODE = ("adf", "target_app", "decoy_app", "config", "tools", "data/models")


@dataclass(frozen=True)
class Step:
    name: str
    out: str                    # the file that says it is done, below the folder of results
    command: str                # for the reported run, {out} is that file
    rehearsal: str              # the same, small, on development seeds
    needs: str = ""             # "juiceshop", "vampi", "memos", "vikunja" or "libinjection"


_OWN = "tools.own_view_eval --sessions 12 --shards 4 --fresh-seeds --out {out}"
_OWN_SMALL = "tools.own_view_eval --sessions 2 --shards 2 --out {out}"
_BY_ITSELF = "tools.protect_eval {} --sessions 12 --shards {} --fresh-seeds --out {{folder}}"
_BY_ITSELF_SMALL = "tools.protect_eval {} --sessions 2 --shards 2 --out {{folder}}"
STEPS = [
    Step("Portal, scripts", "containment/summary.json", "tools.containment_eval --seeds 20 --fresh-seeds --out-dir {folder}",
         "tools.containment_eval --seeds 2 --attack 20 --benign 15 --out-dir {folder}"),
    Step("Portal, honest searches with an apostrophe", "apostrophe_portal.json", "tools.apostrophe_portal --sessions 20 --fresh-seeds --out {out}",
         "tools.apostrophe_portal --sessions 4 --out {out}"),
    Step("Portal, injections behind filler", "padded_portal.json", "tools.padded_portal --sessions 10 --fresh-seeds --out {out}", "tools.padded_portal --sessions 1 --out {out}"),
    # the same traffic as in the first step, with the two detectors that can be chosen instead (docs/SEM8_PLAN.md, F)
    *(Step(f"Portal, scripts, {called}", f"containment_{name}/summary.json", f"tools.containment_eval --seeds 20 --arms forward_first,contain --detector {name} --fresh-seeds --out-dir {{folder}}",
           f"tools.containment_eval --seeds 2 --attack 20 --benign 15 --arms forward_first,contain --detector {name} --out-dir {{folder}}")
      for name, called in (("limited", "the first detector with its limits"), ("second", "the second detector"))),
    Step("Inputs others collected", "foreign_inputs.json", "tools.foreign_inputs --fresh-seeds --out {out}", "tools.foreign_inputs --out {out}", "libinjection"),
    Step("Juice Shop, scripts, the second detector", "twin_juiceshop_second.json", "tools.twin_eval --sessions 48 --second --fresh-seeds --out {out}",
         "tools.twin_eval --sessions 12 --second --out {out}", "juiceshop"),
    Step("Juice Shop, scripts", "twin_juiceshop.json", "tools.twin_eval --sessions 48 --fresh-seeds --out {out}",
         "tools.twin_eval --sessions 12 --out {out}", "juiceshop"),
    Step("Own view, Juice Shop", "own_view.json", _OWN, _OWN_SMALL, "juiceshop"),
    Step("Own view, nobody moved", "own_view_nobody_moved.json", _OWN + " --nobody-moved", _OWN_SMALL + " --nobody-moved", "juiceshop"),
    Step("Hiding values instead", "redaction.json", _OWN + " --redact", _OWN_SMALL + " --redact", "juiceshop"),
    Step("Two identities", "two_identities.json", "tools.two_identities --shards 2 --fresh-seeds --out {out}",
         "tools.two_identities --shards 1 --place address --out {out}", "juiceshop"),
    # the times in full in the rehearsal too: with ten pairs the interval was 0.78 to 1.37, which says nothing
    Step("Two worlds", "two_worlds.json", "tools.two_worlds --each 60 --pairs 150 --fresh-seeds --out {out}",
         "tools.two_worlds --each 6 --pairs 150 --out {out}", "juiceshop"),
    Step("Own view, VAmPI", "own_view_vampi.json", "tools.own_view_vampi --sessions 12 --shards 2 --fresh-seeds --out {out}",
         "tools.own_view_vampi --sessions 2 --shards 2 --out {out}", "vampi"),
    Step("Own view, VAmPI, nobody moved", "own_view_vampi_nobody_moved.json",
         "tools.own_view_vampi --sessions 12 --shards 2 --nobody-moved --fresh-seeds --out {out}",
         "tools.own_view_vampi --sessions 2 --shards 2 --nobody-moved --out {out}", "vampi"),
    Step("Two worlds, VAmPI", "two_worlds_vampi.json", "tools.two_worlds_vampi --each 60 --pairs 150 --fresh-seeds --out {out}",
         "tools.two_worlds_vampi --each 6 --pairs 150 --out {out}", "vampi"),
    Step("Own view, memos", "own_view_memos.json", "tools.own_view_memos --sessions 12 --shards 3 --fresh-seeds --out {out}",
         "tools.own_view_memos --sessions 2 --shards 2 --out {out}", "memos"),
    Step("Settings nobody wrote, memos", "protect/protect_memos_answered.json", _BY_ITSELF.format("memos", 3), _BY_ITSELF_SMALL.format("memos"), "memos"),
    Step("Settings nobody wrote, VAmPI", "protect/protect_vampi_answered.json", _BY_ITSELF.format("vampi", 2), _BY_ITSELF_SMALL.format("vampi"), "vampi"),
    Step("Settings nobody wrote, Juice Shop", "protect/protect_juiceshop_answered.json", _BY_ITSELF.format("juiceshop", 4), _BY_ITSELF_SMALL.format("juiceshop"), "juiceshop"),
    *(Step(f"Whose data had left, {called}", f"breach_{name}.json", f"tools.breach_eval {name} --sessions 2 --fresh-seeds --out {{out}}",
           f"tools.breach_eval {name} --kinds {kinds} --out {{out}}", name)
      for name, called, kinds in (("vampi", "VAmPI", "encoded_dump,blind,signs_in"), ("memos", "memos", "read_by_writing,files,signs_in"), ("juiceshop", "Juice Shop", "encoded_dump,blind,shop"))),
    *(Step(f"The judge, {called}", f"judge_{name}.json", f"tools.judge_eval {name} --sessions 2 --fresh-seeds --cases {{folder}}/judge_cases_{name}.jsonl --out {{out}}",
           f"tools.judge_eval {name} --sessions 1 --kinds {kinds} --cases {{folder}}/judge_cases_{name}.jsonl --out {{out}}", name)
      for name, called, kinds in (("vampi", "VAmPI", "encoded_dump,book_walk,signs_in"), ("memos", "memos", "read_by_writing,one_by_one,signs_in"), ("juiceshop", "Juice Shop", "blind_login,basket_walk,shop,buyer"))),
    # one size only: twelve people who join. That it fails is a result too, and is written into the file
    Step("An application it was not made with, Vikunja", "stranger.json", "tools.stranger_eval --fresh-seeds --out {out}", "tools.stranger_eval --out {out}", "vikunja"),
    # full size in the rehearsal too: it has no seeds. The arms `..._as_before` show that the attack works if nothing is done about it
    Step("A decoy that is made slow", "slow_decoy.json", "tools.slow_decoy --out {out}", "tools.slow_decoy --out {out}", "juiceshop"),
    # the times: one set of copies and nothing beside it
    Step("Times with own view", "own_view_times.json", "tools.own_view_eval --sessions 3 --only benign --nobody-moved --fresh-seeds --out {out}",
         "tools.own_view_eval --sessions 1 --only benign --nobody-moved --out {out}", "juiceshop"),
    Step("Times without it", "own_view_times_without.json", "tools.own_view_eval --sessions 3 --only benign --nobody-moved --without --fresh-seeds --out {out}",
         "tools.own_view_eval --sessions 1 --only benign --nobody-moved --without --out {out}", "juiceshop"),
    # full size in the rehearsal too: it has no seeds to save, and with ten pairs it cannot tell a fault from noise (it found one on 2026-12-29)
    Step("Can the decoy be told by its speed, portal", "timing_portal.json", "tools.timing_equivalence --pairs 150 --out {out}",
         "tools.timing_equivalence --pairs 150 --out {out}"),
    Step("Can the decoy be told by its speed, Juice Shop", "timing_juiceshop.json",
         "tools.timing_equivalence --application juiceshop --pairs 60 --out {out}",
         "tools.timing_equivalence --application juiceshop --pairs 60 --out {out}", "juiceshop"),
]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=False).stdout.strip()


def code_is_tagged() -> str:
    """Empty if the code on disk is the tagged code, or what is wrong."""
    if not git("tag", "--list", TAG):
        return f"there is no tag {TAG}: run the rehearsal, commit, then `git tag {TAG}`"
    changed = git("diff", "--name-only", TAG, "--", *CODE).splitlines() + git("ls-files", "-o", "--exclude-standard", "--", *CODE).splitlines()
    return f"not the tagged code: {', '.join(changed[:5])}" if changed else ""


def missing(steps: list[Step]) -> list[str]:
    needs, out = {s.needs for s in steps}, []
    if "juiceshop" in needs and not os.environ.get("JUICESHOP_DIR") and not shutil.which("docker"):
        out.append("JUICESHOP_DIR is not set and there is no Docker (tools/fetch_juiceshop.py)")
    if "vampi" in needs and not (os.path.isdir(os.environ.get("VAMPI_DIR", "")) and os.path.isfile(os.environ.get("VAMPI_PYTHON", ""))):
        out.append("VAMPI_DIR and VAMPI_PYTHON are not set (tools/vampi_stack.py)")
    out += [f"{name} is not set to the program ({where})" for need, name, where in
            (("memos", "MEMOS_BIN", "tools/memos_stack.py"), ("vikunja", "VIKUNJA_BIN", "tools/stranger_eval.py")) if need in needs and not os.path.isfile(os.environ.get(name, ""))]
    if "libinjection" in needs and not os.path.isfile(os.path.join(os.environ.get("LIBINJECTION", ""), "data", "false_positives.txt")):
        out.append("LIBINJECTION is not set to a copy of its repository (tools/foreign_inputs.py)")
    if shutil.disk_usage(tempfile.gettempdir()).free < 3e9:
        out.append(f"less than 3 GB free in {tempfile.gettempdir()}: every set of copies needs room")
    return out


def attempts(log: Path) -> list[dict]:
    return json.loads(log.read_text(encoding="utf-8")) if log.exists() else []


def is_done(step: Step, into: Path) -> bool:
    """Finished without an error. A file alone does not say so: the portal's run writes one when a part of it failed."""
    return (into / step.out).exists() and any(a["step"] == step.name and a["exit"] == 0 for a in attempts(into / "reported_run.json"))


def perform(step: Step, into: Path, rehearse: bool) -> int:
    out, log = into / step.out, into / "reported_run.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    words = (step.rehearsal if rehearse else step.command).split()
    command = [sys.executable, "-m", *(w.format(out=out, folder=out.parent) for w in words)]
    entry = {"step": step.name, "command": " ".join(words), "commit": git("rev-parse", "HEAD"), "rehearsal": rehearse,
             "began": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "exit": None}
    log.write_text(json.dumps([*attempts(log), entry], indent=1) + "\n", encoding="utf-8")       # before it starts: a crash leaves a trace too
    began = time.time()
    with (into / "reported_run.log").open("a", encoding="utf-8") as said:
        said.write(f"\n##### {step.name}\n")
        said.flush()
        code = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT, check=False).returncode
    entry |= {"exit": code, "seconds": round(time.time() - began)}
    log.write_text(json.dumps([*attempts(log)[:-1], entry], indent=1) + "\n", encoding="utf-8")
    print(f"{'ok    ' if code == 0 else 'FAILED'} {entry['seconds']:5}s  {step.name}", flush=True)
    return code


def write_up(into: Path, tables: Path, draft: bool) -> int:
    """The paper's tables, and the numbers for its sentences."""
    from tools import paper_facts
    own = [str(into / f) for f in ("own_view_nobody_moved.json", "redaction.json", "two_identities.json", "own_view_vampi_nobody_moved.json", "two_worlds.json",
                                 "two_worlds_vampi.json")]
    code = subprocess.run([sys.executable, "-m", "tools.paper_tables", "--portal", str(into / "containment/summary.json"),
                           "--shop", str(into / "twin_juiceshop.json"), "--own-view", *own, "--out", str(tables),
                           *(["--draft"] if draft else [])], check=False).returncode
    print("\n" + paper_facts.facts(into, draft=draft))
    return code


def main() -> None:
    ap = argparse.ArgumentParser(description="The reported run of the second paper, without the parts that need a GPU.")
    ap.add_argument("--rehearse", action="store_true", help="small and on development seeds, into a new folder outside the project")
    ap.add_argument("--check", action="store_true", help="say what is missing and what is done; run nothing")
    ap.add_argument("--into", type=Path, help="folder of results; default data/eval, for a rehearsal a new temporary one")
    args = ap.parse_args()
    into = args.into or Path(tempfile.mkdtemp(prefix="adf-rehearsal-") if args.rehearse else "data/eval")
    wrong = missing([s for s in STEPS if not is_done(s, into)])
    if not args.rehearse and (fault := code_is_tagged()):
        wrong.append(fault)
    if args.check:
        for s in STEPS:
            print(f"{'done' if is_done(s, into) else 'open'}  {s.name}\n      python -m {s.command.format(out=(into / s.out).as_posix(), folder=(into / s.out).parent.as_posix())}")
        print("\nGPU, by hand: the agent runs in SEM8_PLAN section 5, and tools.own_view_replay on them.")
    if wrong:
        raise SystemExit("\n" + "\n".join(f"- {w}" for w in wrong))
    if args.check:
        return
    into.mkdir(parents=True, exist_ok=True)
    print(f"results go to {into}")
    failed = [s.name for s in STEPS if not is_done(s, into) and perform(s, into, args.rehearse)]
    if failed:
        raise SystemExit(f"failed: {', '.join(failed)}. See {into / 'reported_run.log'}; the finished steps are kept.")
    raise SystemExit(write_up(into, into / "tables" if args.rehearse else Path("writing/paper-containment/latex/results"), draft=args.rehearse))


if __name__ == "__main__":
    main()
