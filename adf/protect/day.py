"""
What happened on this site? One command, one page, for whoever runs it (semester 8)

    python -m adf.protect day --site site --out today.html

It asks the judge who got private data of others, makes a breach report on each of them, lets the detector learn from it, and writes down what a person has to do now: tell these
people, look at these visitors. Nothing on the page is loaded from anywhere, there is no script in it, and all that visitors typed is escaped: they know that somebody will read it.
"""

from __future__ import annotations

import html
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from adf.protect.breach import Breach, Sent, caught, from_log, investigate
from adf.protect.judge import Verdict
from adf.protect.retest import judge_day
from adf.protect.learn import Learnt
from adf.protect.site import Site
from adf.protect.teach import About, Lesson, Visit, first_moved, read, site_dialect, teach, verdicts_on, visits

MOST = 20


@dataclass
class Case:
    verdict: Verdict
    sent: list[Sent]
    breach: Breach | None               # None: not looked at, there were too many
    detector: str                       # what the detector had made of them
    altered: dict[str, set[str]] = field(default_factory=dict)      # person -> what of theirs they have changed


@dataclass
class Day:
    requests: int
    visitors: int
    began: str
    ended: str
    cases: list[Case] = field(default_factory=list)
    lesson: Lesson | None = None
    unlike: int = 0
    seconds: float = 0.0
    own_view: bool = False
    caught: dict[str, int] = field(default_factory=dict)    # session -> its requests that only the decoy has answered

    @property
    def concerned(self) -> dict[str, dict[str, set[str]]]:
        """Person -> what of theirs -> the sessions that got it."""
        out: dict = defaultdict(lambda: defaultdict(set))
        for c in self.cases:
            for who, what in c.altered.items():
                for x in what:
                    out[who][f"changed: {x}"].add(c.verdict.session)
            if c.breach:
                for p in c.breach.people:
                    for what in [*p.plain, *(p.hidden_in or ["something"] if p.hidden else []), *(f"possibly {x}" for x in c.breach.more)]:
                        out[p.called][what].add(c.verdict.session)
                for who, what in c.breach.outside.items():
                    for x in what:
                        out[str(c.breach.called.get(who, who))][x].add(c.verdict.session)
        return out


def _seen_by_detector(v: Visit | None) -> str:
    if v is None:
        return "not known"
    if any(r.session.in_decoy for r in v.records):
        return "moved them to the copy"
    return "would have moved them" if first_moved(v, None, None) is not None else "had not noticed them"


def look(site: Site, learnt: Learnt, logs: Iterable[Path], *, seed: int, known: About, not_hostile: Iterable[str] = (), most: int = MOST, may: str = "", staff: str = "") -> Day:
    logs = list(logs)
    sent = from_log(logs, everybody=True)
    if not sent:
        return Day(0, 0, "", "", own_view=bool(learnt.settings), caught=caught(logs))
    judge = judge_day(site, learnt, sent, seed=seed, may=may, staff=staff)
    verdicts = judge.judge()
    for v in verdicts:
        if v.session in set(not_hostile):
            v.allowed()
    by = defaultdict(list)
    for s in sent:
        by[s.session].append(s)
    seen = visits(read(logs), verdicts_on(sent, verdicts), site_dialect(learnt.finish()), verdicts_on(sent, verdicts, "in_vain"))
    of = {v.session: v for v in seen}
    hostile = sorted((v for v in verdicts if v.hostile), key=lambda v: -len(v.harmful))
    with ThreadPoolExecutor(2) as pool:                 # each of them has copies of its own
        found = list(pool.map(lambda x: investigate(site, learnt, by[x[1].session], seed=seed + 1 + x[0]), enumerate(hostile[:most])))
    cases = [Case(v, by[v.session], found[n] if n < len(found) else None, _seen_by_detector(of.get(v.session)), judge.altered(v.session)) for n, v in enumerate(hostile)]
    return Day(len(sent), len(verdicts), sent[0].at, max(s.at for s in sent), cases, teach(seen, known), len(judge.unlike_the_log), judge.seconds + sum(b.seconds for b in found), bool(learnt.settings), caught(logs))


# -- the page ---------------------------------------------------------------------------------

_STYLE = """
:root{--ground:#fbfaf7;--ink:#1d2321;--soft:#5b6561;--line:#dcdad2;--mark:#9c2f1f;--good:#1d6b52;--tint:#f3e9e5}
@media (prefers-color-scheme:dark){:root{--ground:#161a19;--ink:#e6e8e3;--soft:#9aa5a0;--line:#313836;--mark:#ef8f7c;--good:#74c8a8;--tint:#2a201d}}
*{box-sizing:border-box}
body{margin:0;background:var(--ground);color:var(--ink);font:16px/1.55 Georgia,'Times New Roman',serif}
main{max-width:60rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}
h1{font-size:clamp(1.6rem,4vw,2.3rem);line-height:1.2;font-weight:600;margin:0 0 .5rem;text-wrap:balance}
h2{font-size:1.2rem;font-weight:600;margin:2.75rem 0 .75rem;padding-top:.75rem;border-top:2px solid var(--ink)}
h3{font-size:1rem;margin:0 0 .35rem;overflow-wrap:anywhere}
p,li{max-width:44rem}
.soft,.what{color:var(--soft)}.bad{color:var(--mark)}.good{color:var(--good)}
code,.what,.asks{font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;vertical-align:top;padding:.5rem .75rem .5rem 0;border-bottom:1px solid var(--line)}
th{font-weight:600;font-size:.85rem;color:var(--soft)}
section.case{padding:1rem 0;border-bottom:1px solid var(--line)}
details{margin-top:.5rem}summary{cursor:pointer;color:var(--soft)}
.asks{list-style:none;padding:0;margin:.5rem 0}.asks li{max-width:none;padding:.15rem .5rem}.asks .got{background:var(--tint)}
"""


def _e(text: object) -> str:
    return html.escape("".join(c if c.isprintable() else "\ufffd" for c in str(text)), quote=True)


def _ask(s: Sent) -> str:
    said = f"{s.method} {s.path}{'?' + s.query if s.query else ''}"
    body = "" if any(w in s.path.lower() for w in ("login", "signin", "sign-in", "auth", "password")) else s.body       # may be somebody's password
    return _e(said[:240] + (" " + body[:200] if body else ""))


def _case(c: Case, number: int) -> str:
    v, b, got = c.verdict, c.breach, set(c.verdict.harmful)
    how = [f"signed in as {_e(', '.join(v.accounts))}" if v.accounts else "never signed in"]
    if b and b.posed_as:
        how.append(f"acted as {_e(', '.join(b.posed_as))} without that password being typed")
    if b is None:
        whose = '<p class="bad">Not looked into: there were more of them than --most allows. Whose data it was: <code>breach --session</code>.</p>'
    else:
        people = {p.key for p in b.people} | b.outside.keys()
        whose = f"<p>Data of <strong>{len(people)}</strong> of {b.everybody} people.</p>" if people or not c.altered else ""
        if not b.complete:
            whose += '<p class="bad">Not complete: answers depended on more people than could be named. Treat everybody as concerned.</p>'
        if b.unlike_the_log:
            whose += f'<p class="soft">{len(b.unlike_the_log)} answers came out differently than in the log, and nothing is certain about these.</p>'
    if c.altered:
        whose += f"<p>Changed what belongs to <strong>{_e(', '.join(sorted(c.altered)))}</strong>.</p>"
    did = " or ".join([*(["gave them data of others"] if v.of_others or not v.changed else []), *(["changed what is others'"] if v.changed else [])])
    asks = "".join(f'<li{" class=got" if n in got else ""}>{n + 1}. {_ask(s)}</li>' for n, s in enumerate(c.sent[:300]))
    return (f'<section class="case"><h3>Visitor {number}</h3><p class="soft">Session <code>{_e(v.session)}</code>, {_e(c.sent[0].at[:19].replace("T", " "))}, {"; ".join(how)}. '
            f'The detector {_e(c.detector)}.</p>{whose}<details><summary>{len(got)} of {len(c.sent)} requests {did}</summary><ol class="asks">{asks}</ol></details></section>')


def page(day: Day) -> str:
    people, n = day.concerned, len(day.cases)
    if not day.requests:
        head, first = "Nobody was there", "<p>The log has no request in it that was answered.</p>"
    elif not n:
        head, first = "Nobody got private data of anybody else", ""
    else:
        got, changed = any(c.verdict.of_others for c in day.cases), any(c.verdict.changed for c in day.cases)
        head = f"{n} visitor{'s' if n > 1 else ''} {' or '.join([*(['got'] if got or not changed else []), *(['changed'] if changed else [])])} private data of {len(people)} {'people' if len(people) != 1 else 'person'}"
        first = "<p>Look at each visitor first: somebody whose work it is to see others' data is named here too, and can be excused with <code>--not-hostile</code>. Then tell the people in the table.</p>"
        if day.own_view:
            first += ('<p class="good">If the site was served with own view at the time, what these visitors saw was invented, and this page says what would have left without it. '
                      "Then nobody has to be told anything.</p>")
    parts = [f"<h1>{head}</h1>", f'<p class="soft">{day.requests} requests of {day.visitors} visitors, {_e(day.began[:16].replace("T", " "))} to {_e(day.ended[:16].replace("T", " "))}. '
             f"All of them were made again on copies of the site in {day.seconds:.0f} seconds. The site itself was not touched.</p>", first]
    if day.caught:
        parts.append(f"<p>The detector moved {len(day.caught)} visitor{'s' if len(day.caught) > 1 else ''} to the decoy. What only the decoy answered ({sum(day.caught.values())} requests) held invented data and is not judged here.</p>")
    if people:
        number = {c.verdict.session: k for k, c in enumerate(day.cases, 1)}
        by_whom = lambda what: ", ".join(map(str, sorted(number[s] for s in set().union(*what.values()))))
        rows = "".join(f'<tr><td>{_e(who)}<div class="what">{_e(", ".join(sorted(what)))}</div></td><td>{by_whom(what)}</td></tr>' for who, what in sorted(people.items()))
        table = f'<h2>Whose data it was</h2><div class="scroll"><table><tr><th>Person, and what of theirs</th><th>Got by visitor</th></tr>{rows}</table></div>'
    if n:
        parts += ["<h2>Who got it</h2>", *(_case(c, k) for k, c in enumerate(day.cases, 1)), table if people else ""]
    if day.lesson and any(day.lesson.weights):
        said = day.lesson.lines()
        parts.append("<h2>What the detector can learn from it</h2><p>Requests like these are dangerous on this site. <code>serve --taught</code> uses it from then on.</p>"
                     f'<ul class="asks">{"".join(f"<li>{_e(x.strip())}</li>" for x in said[2:-1])}</ul><p>{_e(said[-1])}</p>')
    parts.append("<h2>What this page cannot know</h2><p>Attacks that obtained nothing; pages everybody may open; data kept outside the database; what can be read from how long an answer takes."
                 + (f" {day.unlike} answers came out with another status than in the log." if day.unlike else "") + "</p>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{_e(head)}</title><style>{_STYLE}</style></head>"
            f"<body><main>{''.join(parts)}</main></body></html>\n")
