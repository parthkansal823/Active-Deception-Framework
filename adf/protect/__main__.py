"""
Protect a website with own view, without describing it first.

    python -m adf.protect learn --start "./board --port {port} --data {data}" --database /var/board/board.db --out site
    python -m adf.protect serve --site site --application http://127.0.0.1:5230 --port 8080

`learn` starts copies of the application with invented people in them, finds out how it works, asks what it cannot decide, and puts the result on trial.
`breach` says, when somebody was caught, whose data they had got before that.
`judge` reads the log and says who got data of others at all, also those nobody had noticed.
`teach` lets the detector learn from the judge which requests are dangerous on this site.
`day` does these three for a whole log and writes one page about it.
`grow` lets it learn by itself, every night: it attacks the site on copies, so nobody has to be attacked first. `serve --grow 24` does it while it serves.
`holes` makes tests out of what attackers did, with invented people in them. `retest` tries a repaired version of the application with them.
`holes --practise` does not wait for an attacker: it looks for holes on copies of the site, out of what honest visitors asked, and makes the same tests of what it finds.
`lock` closes what practice finds: from then on the proxy asks whose a thing is, where the program forgets to. `serve --only-locks` needs no copy of the site.
`trace` takes a file that was found somewhere and says which visitor had what is in it.
`watch` stands in front of the real one, changes nothing and writes everything down for these.
`serve` stands in front of the real one and protects it. The folder of the site holds real private data while it serves: protect it like the database.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from adf.features.taught import Taught
from adf.protect.breach import caught, from_log, investigate
from adf.protect.check import Trial
from adf.protect.day import MOST, look, page
from adf.protect.grow import begin, begun, put, tonight
from adf.protect.judge import lines
from adf.protect.learn import Learner, Learnt, make_twin
from adf.protect.lock import Locksmith, keep_locks
from adf.protect.mix import choose
from adf.protect.practise import OwnHoles
from adf.protect.retest import Maker, judge_day
from adf.protect.retest import retest as try_again
from adf.protect.serve import locked, protected, start_proxy, watching
from adf.protect.site import NoRoom, Site
from adf.protect.teach import Lesson, about_sites, read, save, site_dialect, verdicts_on, visits
from adf.protect.teach import teach as learn_from
from adf.protect.trace import Known, read_leak, remember, settle, there_for
from adf.protect.trace import look as look_into
from adf.proxy.locks import save as save_locks


def logs_of(args) -> list[Path]:
    logs = [Path(f) for f in args.log] or sorted((Path(args.site) / "logs").glob("proxy*.jsonl"))
    if not logs:
        raise SystemExit(f"There is no log in {Path(args.site) / 'logs'}. `watch` or `serve` write it, or say where it is: --log")
    return logs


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
    if args.mix:
        print("\nValues that several people share, tried on copies:")
        choose(site, learnt, args.mix, seed=seed)
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    site.save(folder / "site.json")
    learnt.save(folder / "learnt.json")
    return check(args, site, learnt, folder)


def watch(args) -> int:
    """Changes nothing and writes everything down, for the judge."""
    folder = Path(args.site)
    learnt = Learnt.load(folder / "learnt.json")
    (folder / "logs").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    proxy = start_proxy(watching(learnt.finish(), real=args.application, port=args.port, logs=folder / "logs"), args.host)
    try:
        print(f"Watching: http://127.0.0.1:{args.port}. Nothing is changed and nobody is stopped. What happened: python -m adf.protect day --site {folder}", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            return proxy.wait() or 1
    finally:
        proxy.terminate()
        proxy.wait(10)
    return 0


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


def lock(args) -> int:
    """Attack the site on copies, and close what has an owner. 0: all that was found is closed. 1: something is still open."""
    folder = Path(args.site)
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.database:
        site.database = args.database
    if site.server:
        raise SystemExit("The site can be attacked on a copy only if it keeps its data in SQLite.")
    if not (sent := from_log(logs_of(args), everybody=True)):
        raise SystemExit("The log has no request in it that was answered by the site itself. Practice begins with what honest visitors ask: python -m adf.protect watch")
    with tempfile.TemporaryDirectory(prefix="adf-lock-") as d:
        smith = Locksmith(site, learnt, sent, Path(d) / "practice", seed=secrets.randbelow(2**31), may=args.may_change, staff=args.staff_words, not_hostile=args.not_hostile, say=print)
        smith.make_locks()
        out = keep_locks(smith, folder)
    print("\n".join(out.lines()))
    if out.locks:
        print(f"Next: python -m adf.protect serve --site {folder} --only-locks --application http://... --port 8080. A proxy that is running reads them by itself.")
    return int(bool(out.open))


def serve_locked(args) -> int:
    """One proxy, and nothing else. What the application says goes out as it is, but for the holes that are closed."""
    folder = Path(args.site)
    if not (folder / "locks.json").exists() and not args.grow:
        raise SystemExit("There are no locks yet: python -m adf.protect lock --site " + str(folder))
    if args.taught or args.try_changes or args.for_whom:
        raise SystemExit("--only-locks shows everybody the application itself, without a detector and without copies. Leave --taught, --try-changes and --for-whom out, or leave --only-locks out")
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if not (folder / "locks.json").exists():
        save_locks([], folder / "locks.json")
    if not (folder / "plan.json").exists():
        with tempfile.TemporaryDirectory(prefix="adf-serve-") as d:
            site.snapshot(Path(d) / "now.sqlite")
            make_twin(Path(d) / "now.sqlite", Path(d) / "twin", 1, learnt.kinds())[0].save(folder / "plan.json")
    (folder / "logs").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    proxy = start_proxy(locked(learnt.finish(), folder, real=args.application, live=site.database, port=args.port, logs=folder / "logs", may_see=args.staff_words), args.host)
    more = [*(["--staff-words", args.staff_words] if args.staff_words else []), *(["--may-change", args.may_change] if args.may_change else []), "--locks"]
    try:
        print(f"Locked: http://127.0.0.1:{args.port}. Everybody must come in here, and nobody at {args.application} directly. Ctrl+C ends it.", flush=True)
        with contextlib.suppress(KeyboardInterrupt), growing(folder, args.grow, *more):
            return proxy.wait() or 1
    finally:
        proxy.terminate()
        proxy.wait(10)
    return 0


def serve(args) -> int:
    if args.only_locks:
        return serve_locked(args)
    if bool(args.for_whom) != bool(args.assistant):
        raise SystemExit("--for-whom and --assistant belong together: the header, and the account that may use it")
    folder = Path(args.site)
    if not (folder / "passed").exists():
        raise SystemExit("This site has not passed its trial: python -m adf.protect check --site " + str(folder))
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.grow and not (folder / "taught.json").exists():
        put(Lesson(Taught(), (0.0, 0.0), 0, 0), folder / "taught.json")         # the detector as delivered, until the first night
    if args.taught and not (folder / "taught.json").exists():
        raise SystemExit("Nothing has been learnt yet: python -m adf.protect teach --site " + str(folder))
    taught = {"ADF_APPLICATION__METER": "taught", "ADF_APPLICATION__TAUGHT": str(folder / "taught.json"), "ADF_APPLICATION__TAUGHT_AGAIN_SECONDS": "10"} if args.taught or args.grow else {}
    (folder / "logs").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with tempfile.TemporaryDirectory(prefix="adf-serve-") as d:
        site.snapshot(Path(d) / "now.sqlite")
        plan, _ = make_twin(Path(d) / "now.sqlite", folder / "twin", seed := secrets.randbelow(2**31), learnt.kinds())
    remember(folder, plan, seed)
    parts: dict = {}
    with protected(site, learnt.finish(), folder / "twin", plan, real=args.application, live=site.database, logs=folder / "logs", port=args.port, host=args.host, parts=parts,
                   try_changes=args.try_changes, **taught, **({"ADF_DECOY__MAY_CHANGE": args.may_change} if args.may_change else {}),
                   **({"ADF_DECOY__STAFF_WORDS": args.staff_words} if args.staff_words else {}), **({"ADF_SESSION__FOR_WHOM_HEADER": args.for_whom, "ADF_DECOY__ASSISTANTS": args.assistant} if args.for_whom else {})) as address:
        print(f"Protected: {address}. Everybody must come in here, and nobody at {args.application} directly. Ctrl+C ends it.", flush=True)
        with contextlib.suppress(KeyboardInterrupt), growing(folder, args.grow, *(["--staff-words", args.staff_words] if args.staff_words else []), *(["--may-change", args.may_change] if args.may_change else [])):
            while not (gone := [name for name, p in parts.items() if p.poll() is not None]):
                time.sleep(0.5)
            print(f"{' and '.join(gone)} has stopped, so nothing is shown any more. Start `serve` again.", file=sys.stderr, flush=True)
            return 1
    return 0


@contextlib.contextmanager
def growing(folder: Path, hours: float, *more: str):
    """The nights, in a process of their own. If it ends, the site is protected as before, by what has been learnt until then."""
    if not hours:
        yield
        return
    p = subprocess.Popen([sys.executable, "-m", "adf.protect", "grow", "--site", str(folder), "--every", str(hours), *more])
    try:
        yield
    finally:
        p.terminate()
        p.wait(30)


def grow(args) -> int:
    """The detector learns by itself: from the day, and from attacking the site on copies."""
    folder = Path(args.site)
    learnt, now, then = Learnt.load(folder / "learnt.json"), Site.load(folder / "site.json"), folder / "then.sqlite"
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if now.server and not args.without_practice:
        print("The site can be attacked on a copy only if it keeps its data in SQLite, so here the detector learns from its visitors alone.")
    there = lambda: [Path(f) for f in args.log] or sorted((folder / "logs").glob("proxy*.jsonl"))
    wait = args.every and (begun(folder) or not there())        # what was watched before is a day to begin with
    if wait and not begun(folder):
        begin(now, folder)
    while True:
        if wait:
            time.sleep(args.every * 3600)
        wait = bool(args.every)
        site = replace(now, database=args.database or str(then)) if args.database or then.exists() and not now.server else now
        try:
            found = tonight(site, now, learnt, folder, there() if args.every else logs_of(args), seed=secrets.randbelow(2**31), not_hostile=args.not_hostile, practise=not (args.without_practice or now.server),
                            staff_words=args.staff_words, may=args.may_change, accept_staff=args.new_staff_is_right, locks=args.locks, say=lambda x: print(x, flush=True))
        except Exception as e:                          # the next night is another one
            if not args.every:
                raise
            print(f"This night taught nothing: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            continue
        if found:
            print("\n".join(found.lines()), flush=True)
        if not args.every:
            return 0


def breach(args) -> int:
    """Whose data had left before the attacker was stopped."""
    folder = Path(args.site)
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.database:
        site.database = args.database
    sent = from_log(logs_of(args), args.session)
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
    sent, moved = from_log(logs := logs_of(args), everybody=True), caught(logs)
    for session, n in moved.items():
        print(f"CAUGHT   {session}: moved to the decoy by the detector. {n} of their requests were answered there, with invented data, and are not judged")
    if not sent:
        print("The log has no request in it that was answered by the site itself.")
        return 0
    j = judge_day(site, learnt, sent, seed=secrets.randbelow(2**31), may=args.may_change, staff=args.staff_words)
    verdicts = j.judge()
    print("\n".join(lines(verdicts)))
    print(f"\n{len(sent)} requests of {len(verdicts)} sessions, made again on {j.copies} copies in {j.seconds:.0f} seconds. {len(j.unlike_the_log)} were answered with another status than in the log.\n"
          + (f"{len(j.too_fast)} were refused by a copy because there were too many (429). They prove nothing: if the application has a switch for this limit, turn it off in the start command.\n" if j.too_fast else "") +
          "Not seen: attacks that obtained nothing, and pages everybody may open. Staff who may see everybody are named too. Whose data it was: `breach --session`.")
    return 1 if any(v.hostile for v in verdicts) else 0


def teach(args) -> int:
    """What the judge found, for the detector: whoever does the same again is moved before they get it."""
    folder = Path(args.site)
    site, learnt, now = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json"), Site.load(folder / "site.json")
    if args.database:
        site.database = args.database
    logs = logs_of(args)
    if not (sent := from_log(logs, everybody=True)):
        print("The log has no request in it that was answered.")
        return 1
    verdicts = judge_day(site, learnt, sent, seed=secrets.randbelow(2**31), may=args.may_change, staff=args.staff_words).judge()
    for v in verdicts:
        if v.session in args.not_hostile:           # staff, for example, whose work it is to see everybody
            v.allowed()
    lesson = learn_from(visits(read(logs), verdicts_on(sent, verdicts), site_dialect(learnt.finish()), verdicts_on(sent, verdicts, "in_vain")), about_sites(learnt, site, now))
    print("\n".join([*lines([v for v in verdicts if v.hostile]), "", *lesson.lines()]))
    if not any(lesson.weights):
        return 1
    save(lesson, folder / "taught.json")
    (folder / "taught.json").chmod(0o600)
    print(f"\nWritten to {folder / 'taught.json'}. Look at the sessions named above: if one of them only did their work, say so with --not-hostile. Then: `serve --taught`.")
    return 0


def day(args) -> int:
    """All of it at once, as one page for a person."""
    folder = Path(args.site)
    site, learnt, now = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json"), Site.load(folder / "site.json")
    if args.database:
        site.database = args.database
    found = look(site, learnt, logs_of(args), seed=secrets.randbelow(2**31), known=about_sites(learnt, site, now), not_hostile=args.not_hostile, most=args.most, may=args.may_change, staff=args.staff_words)
    with open(args.out, "w", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:         # it names people
        f.write(page(found))
    if found.lesson and any(found.lesson.weights):
        save(found.lesson, folder / "taught.json")
        (folder / "taught.json").chmod(0o600)
    print(f"{len(found.cases)} of {found.visitors} visitors got private data of others, of {len(found.concerned)} people. The page: {args.out}")
    return 1 if found.cases else 0


def holes(args) -> int:
    """What attackers did, as tests for whoever repairs the site."""
    folder, out = Path(args.site), Path(args.out or Path(args.site) / "holes")
    if (out / "tests.json").exists() and not args.again:
        raise SystemExit(f"{out} holds earlier tests. Give another folder with --out, or --again to replace them.")
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.database:
        site.database = args.database
    if site.server:
        raise SystemExit("Tests of attacks can be made for sites that keep their data in SQLite only.")
    if not (sent := from_log(logs_of(args), everybody=True)):
        print("The log has no request in it that was answered by the site itself.")
        return 0
    tests = (OwnHoles if args.practise else Maker)(site, learnt, sent, out, seed=secrets.randbelow(2**31), may=args.may_change, staff=args.staff_words, not_hostile=args.not_hostile, say=print).make()
    for n, h in enumerate(tests.holes, 1):
        print(f"  {n}. {h.name}  ({h.does_it()}; {h.used()}; {len(h.steps)} request{'s' * (len(h.steps) > 1)}, and {len(h.ways)} other ways to ask)")
    print("\n".join(f"  NO TEST: {x}" for x in tests.lost))
    if tests.holes:
        print(f"Written to {out}. All people in it are invented, and what {'an' if args.practise else 'the'} attacker typed stands there as they typed it. Next, with the repaired version:\n  python -m adf.protect retest --holes {out} --start '...'")
    return 0


def retest(args) -> int:
    """Is it closed now, and does everything else still work? 0: yes. 1: no. 2: it does not run with these data. 3: nothing can be said, the disk is full."""
    folder = Path(args.holes)
    if not (folder / "tests.json").exists():
        raise SystemExit(f"There are no tests in {folder}: python -m adf.protect holes")
    inside = args.inside or (Site.load(Path(args.site) / "site.json").inside if (Path(args.site) / "site.json").exists() else "")
    if not inside:
        raise SystemExit("Where in {data} does the application look for its database? --inside")
    try:
        report = try_again(folder, Site(args.start, str(folder / "people.sqlite"), args.folder, inside))
    except RuntimeError as e:
        print(f"This version does not run with the database of the tests: {e}")
        return 2
    print("\n".join(report.lines()))
    print(f"\n{'REPAIRED' if report.passed else 'NOT YET'}. {report.copies} copies, {report.seconds:.0f} seconds. An answer that is different may be meant: that is for a person to say.")
    return 0 if report.passed else 1


def trace(args) -> int:
    """A file was found somewhere: who of the visitors had what is in it?"""
    folder = Path(args.site)
    site, learnt = Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")
    if args.database:
        site.database = args.database
    logs, seed = logs_of(args), secrets.randbelow(2**31)
    known = Known.on(site, learnt, seed=seed)
    text, files = read_leak(args.leak)
    found = look_into(text, known, (folder / "shown").glob("*.json"), files)
    if found.pieces:
        settle(found, *there_for(found, site, learnt, logs, known, seed=seed, most=args.most))
    print("\n".join(found.lines()))
    return 1 if found.pieces else 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m adf.protect", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    todo = ap.add_subparsers(required=True)
    p = todo.add_parser("learn", help="find out how the application works, and try the protection")
    p.add_argument("--start", required=True, help="the command that starts it, with {port} and, if it needs them, {data} and {database} (for a database server also {db_host}, {db_port}, {db_user}, {db_password}, {db_name})")
    p.add_argument("--database", required=True, help="its SQLite file, postgresql://user:password@host/name or mysql://user:password@host/name (MariaDB). Read only")
    p.add_argument("--folder", default="", help="its own folder, if it runs from there: every copy gets one")
    p.add_argument("--inside", default="", help="where in {data} it looks for its database, if that is not clear")
    p.add_argument("--access-log", default="", help="a web server's log: addresses its pages do not name")
    p.add_argument("--yes", action="append", default=[], metavar="RULE", help="answer a question beforehand, or `all`")
    p.add_argument("--no-questions", action="store_true", help="every answer that is not given is no")
    p.add_argument("--mix", nargs="?", const="all", action="append", metavar="TABLE.COLUMN", help="hand round the values that several people share as well (an illness, a town), wherever honest visitors do not notice. Without a name: every column that may")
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
    p.add_argument("--taught", action="store_true", help="with what `teach` has learnt from the judge")
    p.add_argument("--grow", type=float, default=0, metavar="HOURS", help="with what it teaches itself, and it goes on learning so often: 24. Nobody has to do anything")
    p.add_argument("--only-locks", action="store_true", help="without copies of the site: only the holes that `lock` has closed are closed, and everything else is as the application says. With --grow it looks for new ones every night")
    p.add_argument("--try-changes", choices=["hold", "watch"], default="", help="carry out every change on a further copy first. `hold`: the application only hears of it if it touches nothing of others. "
                   "`watch`: it always does, and the log says what would have been held. SQLite only")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--staff-words", default="", help="with --try-changes and --grow: roles that may see and change what is others', beside admin, staff, moderator and the like: accounting, nurse")
    p.add_argument("--for-whom", default="", metavar="HEADER", help="a program that serves many people with one account, such as a chat assistant, sends in this header the session token of the person it asks for. "
                   "It then gets the real data of that person only. Needs --assistant")
    p.add_argument("--assistant", default="", metavar="NAME", help="with --for-whom: the account that program signs in with")
    p.set_defaults(do=serve)
    p = todo.add_parser("lock", help="attack the site on copies with what honest visitors asked, and close each hole that has an owner, until somebody repairs the program")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.add_argument("--not-hostile", action="append", default=[], metavar="SESSION", help="a session that was allowed to see what it saw")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--staff-words", default="", help="roles whose work it is to see and change what is others', beside admin, staff, moderator and the like: accounting, nurse")
    p.set_defaults(do=lock)
    p = todo.add_parser("watch", help="stand in front of the real application, change nothing and write everything down. The harmless way to begin")
    p.add_argument("--site", default="site")
    p.add_argument("--application", required=True, help="where the real one listens")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--host", default="127.0.0.1")
    p.set_defaults(do=watch)
    p = todo.add_parser("breach", help="whose data had an attacker got before they were stopped? Makes their requests again on copies")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--session", action="append", default=[], help="only this session. Default: all that were caught")
    p.add_argument("--database", default="", help="the data as it was then, from a backup. Default: as it is now")
    p.add_argument("--theirs", action="append", default=[], metavar="NAME", help="another account that is the attacker's own")
    p.add_argument("--not-theirs", action="append", default=[], metavar="NAME", help="an account they signed in to and that is somebody else's")
    p.add_argument("--quiet", action="store_true", help="without the remark about own view")
    p.add_argument("--out", default="", help="write the report there as well, readable by you only")
    p.set_defaults(do=breach)
    p = todo.add_parser("judge", help="who in the log got private data of others? Takes its time, and needs no detector to have noticed them")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--staff-words", default="", help="roles whose work it is to see and change what is others', beside admin, staff, moderator and the like: accounting, nurse")
    p.set_defaults(do=judge)
    p = todo.add_parser("teach", help="let the detector learn from the judge what is dangerous on this site. It never catches less than before")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.add_argument("--not-hostile", action="append", default=[], metavar="SESSION", help="a session the judge names and that was allowed to see what it saw")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--staff-words", default="", help="roles whose work it is to see and change what is others', beside admin, staff, moderator and the like: accounting, nurse")
    p.set_defaults(do=teach)
    p = todo.add_parser("grow", help="let the detector learn by itself: attack the site on copies, judge the day, remember what was learnt, and keep the better detector")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as after the last night, or as it is now")
    p.add_argument("--every", type=float, default=0, metavar="HOURS", help="do not end, and do it again after so many hours. Default: one night, for example from cron")
    p.add_argument("--locks", action="store_true", help="and make a lock for each hole that practice finds, as `lock` does")
    p.add_argument("--without-practice", action="store_true", help="learn from the visitors only")
    p.add_argument("--not-hostile", action="append", default=[], metavar="SESSION", help="a session that was allowed to see what it saw")
    p.add_argument("--staff-words", default="", help="roles whose work it is to see everybody, beside admin, staff, moderator and the like: accounting, nurse")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--new-staff-is-right", action="store_true", help="whoever runs the site by now is allowed to")
    p.set_defaults(do=grow)
    p = todo.add_parser("day", help="what happened? judge, breach and teach in one go, and one page to read")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.add_argument("--not-hostile", action="append", default=[], metavar="SESSION", help="a session that was allowed to see what it saw")
    p.add_argument("--most", type=int, default=MOST, help="so many visitors get a breach report, those who got most first")
    p.add_argument("--out", default="today.html")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--staff-words", default="", help="roles whose work it is to see and change what is others', beside admin, staff, moderator and the like: accounting, nurse")
    p.set_defaults(do=day)
    p = todo.add_parser("holes", help="make tests out of what attackers did, with invented people in them, for whoever repairs the site")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.add_argument("--not-hostile", action="append", default=[], metavar="SESSION", help="a session that was allowed to see what it saw")
    p.add_argument("--may-change", default="", help="what everybody may change of others all the same: message, user.password@/reset")
    p.add_argument("--staff-words", default="", help="roles that may change what is others', beside admin, staff, moderator and the like")
    p.add_argument("--out", default="", help="a folder. Default: holes, in the site's folder")
    p.add_argument("--again", action="store_true", help="replace earlier tests")
    p.add_argument("--practise", action="store_true", help="look for holes that nobody has used yet as well: copies of the site are attacked, which takes some minutes")
    p.set_defaults(do=holes)
    p = todo.add_parser("retest", help="is the hole closed in this version, also for those who ask in another way, and does everything else still work?")
    p.add_argument("--holes", default="site/holes", help="the folder `holes` has written")
    p.add_argument("--start", required=True, help="the command that starts the repaired version, with {port} and, if it needs them, {data} and {database}")
    p.add_argument("--folder", default="", help="its own folder, if it runs from there")
    p.add_argument("--inside", default="", help="where in {data} it looks for its database. Default: as in the site's folder")
    p.add_argument("--site", default="site")
    p.set_defaults(do=retest)
    p = todo.add_parser("trace", help="a file with data was found somewhere: is it from this site, is it real, and which visitor had it?")
    p.add_argument("--leak", required=True, help="what was found: a table, JSON, a page, SQL, any text, an SQLite database, a picture, or a folder of these")
    p.add_argument("--site", default="site")
    p.add_argument("--log", action="append", default=[], help="the proxy's log. May be given several times. Default: all in the site's folder")
    p.add_argument("--database", default="", help="the data as it was when the log begins, from a backup. Default: as it is now")
    p.add_argument("--most", type=int, default=50, help="so many visitors are looked into, those who got most first")
    p.set_defaults(do=trace)
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))      # told to stop, a command stops the copies it has started
    try:
        return args.do(args)
    except NoRoom as e:                                          # no verdict, and not "no" either
        print(e, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
