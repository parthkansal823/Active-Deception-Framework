"""
Protect a website with own view, without describing it first.

    python -m adf.protect learn --start "./board --port {port} --data {data}" --database /var/board/board.db --out site
    python -m adf.protect serve --site site --application http://127.0.0.1:5230 --port 8080

`learn` starts copies of the application with invented people in them, finds out how it works, asks what it cannot decide, and puts the result on trial.
`breach` says, when somebody was caught, whose data they had got before that.
`judge` reads the log and says who got data of others at all, also those nobody had noticed.
`serve` stands in front of the real one. The folder of the site holds real private data while it serves: protect it like the database.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import signal
import sys
import tempfile
import time
from pathlib import Path

from adf.protect.breach import from_log, investigate
from adf.protect.check import Trial
from adf.protect.judge import Judge, lines
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.serve import protected
from adf.protect.site import Site


def answer(learnt: Learnt, yes: list[str], ask: bool) -> None:
    for q in learnt.questions:
        if q.rule in yes or "all" in yes and not q.settled:
            q.yes = True
        elif some := [r for r in q.rule.split(", ") if r in yes]:       # on this page, and not on the others
            q.rule, q.yes = ", ".join(some), True
        elif ask and not q.settled:
            q.yes = input(f"\n{q.ask}\n  (yes: visitors go on seeing it. no: they see an invented one) [y/N] ").strip().lower() in ("y", "yes", "haan", "ha")


def learn(args) -> int:
    folder = Path(args.out)
    if (folder / "learnt.json").exists() and not args.again:
        raise SystemExit(f"{folder} holds an earlier result. Give another folder, or --again to replace it.")
    site = Site(args.start, args.database, args.folder, args.inside)
    log = Path(args.access_log).read_text("utf-8", "replace") if args.access_log else ""
    print("Learning on copies with invented people in them. The real site is not touched.\n")
    seed = secrets.randbelow(2**31)
    learnt = Learner(site, seed=seed, access_log=log).learn()
    print("\n".join(learnt.said))
    for x in learnt.missing:
        print("NOT FOUND:", x)
    if not learnt.login:
        return 2
    answer(learnt, args.yes, sys.stdin.isatty() and not args.no_questions)
    for q in learnt.questions:
        print(f"{'shown ' if q.yes else 'hidden'}  {q.rule}" + {"closed": "   (the page gives away secrets as well)", "published": "   (stands in the program itself)"}.get(q.settled, ""))
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    site.save(folder / "site.json")
    learnt.save(folder / "learnt.json")
    return check(args, site, learnt, folder)


def check(args, site: Site | None = None, learnt: Learnt | None = None, folder: Path | None = None) -> int:
    folder = folder or Path(args.site)
    site, learnt = site or Site.load(folder / "site.json"), learnt or Learnt.load(folder / "learnt.json")
    print("\nOn trial, in front of a copy:")
    report = Trial(site, learnt, seed=secrets.randbelow(2**31)).run()
    print("\n".join(report.lines()))
    (folder / "passed").unlink(missing_ok=True)
    if report.passed:
        (folder / "passed").write_text("\n".join(report.lines()) + "\n", encoding="utf-8")
    print("\n" + (f"PASSED. Next: python -m adf.protect serve --site {folder} --application http://... --port 8080" if report.passed else
                  "NOT PASSED. `serve` will refuse to start with this."))
    return 0 if report.passed else 1


def serve(args) -> int:
    folder = Path(args.site)
    if not (folder / "passed").exists():
        raise SystemExit("This site has not passed its trial: python -m adf.protect check --site " + str(folder))
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    (folder / "logs").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with tempfile.TemporaryDirectory(prefix="adf-serve-") as d:
        site.snapshot(Path(d) / "now.sqlite")
        plan, _ = make_twin(Path(d) / "now.sqlite", folder / "twin", secrets.randbelow(2**31), learnt.kinds())
    parts: dict = {}
    with protected(site, learnt.finish(), folder / "twin", plan, real=args.application, live=site.database, logs=folder / "logs", port=args.port, host=args.host, parts=parts) as address:
        print(f"Protected: {address}. Everybody must come in here, and nobody at {args.application} directly. Ctrl+C ends it.", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            while not (gone := [name for name, p in parts.items() if p.poll() is not None]):
                time.sleep(0.5)
            print(f"{' and '.join(gone)} has stopped, so nothing is shown any more. Start `serve` again.", file=sys.stderr, flush=True)
            return 1
    return 0


def breach(args) -> int:
    """Whose data had left before the attacker was stopped."""
    folder = Path(args.site)
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.database:
        site.database = args.database
    sent = from_log([Path(f) for f in args.log], args.session)
    if not sent:
        print("The application answered nothing to them: no request of a session that was caught, or none of these sessions, is in the log.")
        return 0
    if learnt.settings and not args.quiet:
        print("If the site was served with own view at the time, its answers were invented ones, and this says what would have left without it.\n")
    found = investigate(site, learnt, sent, seed=secrets.randbelow(2**31), theirs=args.theirs, not_theirs=args.not_theirs)
    text = "\n".join([*found.lines(), "", "The requests:", *(f"  {n} {s}" for n, s in enumerate(found.said, 1))])
    print(text)
    if args.out:                                    # it names people
        with open(args.out, "w", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
            f.write(text + "\n")
    return 0 if found.complete else 1


def judge(args) -> int:
    """Everybody in the log, by what they obtained."""
    folder = Path(args.site)
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.database:
        site.database = args.database
    sent = from_log([Path(f) for f in args.log], everybody=True)
    if not sent:
        print("The log has no request in it that was answered.")
        return 0
    j = Judge(site, learnt, sent, seed=secrets.randbelow(2**31))
    verdicts = j.judge()
    print("\n".join(lines(verdicts)))
    print(f"\n{len(sent)} requests of {len(verdicts)} sessions, made again on {j.copies} copies in {j.seconds:.0f} seconds. {len(j.unlike_the_log)} were answered with another status than in the log.\n"
          "Not seen: attacks that obtained nothing, and pages everybody may open. Staff who may see everybody are named too. Whose data it was: `breach --session`.")
    return 1 if any(v.hostile for v in verdicts) else 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m adf.protect", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    todo = ap.add_subparsers(required=True)
    p = todo.add_parser("learn", help="find out how the application works, and try the protection")
    p.add_argument("--start", required=True, help="the command that starts it, with {port} and, if it needs them, {data} and {database}")
    p.add_argument("--database", required=True, help="its SQLite file. Read only")
    p.add_argument("--folder", default="", help="its own folder, if it runs from there: every copy gets one")
    p.add_argument("--inside", default="", help="where in {data} it looks for its database, if that is not clear")
    p.add_argument("--access-log", default="", help="a web server's log: addresses its pages do not name")
    p.add_argument("--yes", action="append", default=[], metavar="RULE", help="answer a question beforehand, or `all`")
    p.add_argument("--no-questions", action="store_true", help="every answer that is not given is no")
    p.add_argument("--again", action="store_true", help="replace an earlier result")
    p.add_argument("--out", default="site")
    p.set_defaults(do=learn)
    p = todo.add_parser("check", help="put the settings on trial again, for example after a new version of the application")
    p.add_argument("--site", default="site")
    p.set_defaults(do=check)
    p = todo.add_parser("serve", help="stand in front of the real application")
    p.add_argument("--site", default="site")
    p.add_argument("--application", required=True, help="where the real one listens")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--host", default="127.0.0.1")
    p.set_defaults(do=serve)
    p = todo.add_parser("breach", help="whose data had an attacker got before they were stopped? Makes their requests again on copies")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", required=True, help="the proxy's log, proxy.*.jsonl. May be given several times")
    p.add_argument("--session", action="append", default=[], help="only this session. Default: all that were caught")
    p.add_argument("--database", default="", help="the data as it was then, from a backup. Default: as it is now")
    p.add_argument("--theirs", action="append", default=[], metavar="NAME", help="another account that is the attacker's own")
    p.add_argument("--not-theirs", action="append", default=[], metavar="NAME", help="an account they signed in to and that is somebody else's")
    p.add_argument("--quiet", action="store_true", help="without the remark about own view")
    p.add_argument("--out", default="", help="write the report there as well, readable by you only")
    p.set_defaults(do=breach)
    p = todo.add_parser("judge", help="who in the log got private data of others? Takes its time, and needs no detector to have noticed them")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", required=True, help="the proxy's log, proxy.*.jsonl. May be given several times")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.set_defaults(do=judge)
    args = ap.parse_args()
    return args.do(args)


if __name__ == "__main__":
    raise SystemExit(main())
