"""
The detector goes on learning, every night, by itself (semester 8)

    python -m adf.protect grow --site site                 # one night, for example from cron
    python -m adf.protect grow --site site --every 24      # or it waits and does it again

Nobody labels anything, nobody chooses anything, and nobody has to be attacked first:

1. The judge reads the day: who obtained private data of others (adf/protect/judge.py)?
2. The detector of that day is marked by it, before it learns anything: whom would it have missed, and whom would it have moved without reason?
3. The site is attacked on a copy (adf/protect/practise.py).
4. A new detector is made from the day, the practice, and what is remembered of earlier nights. It has to do no worse than the old one on all of that, or the old one stays.
5. `serve --taught` takes the new one while it runs.

*What is remembered* has nobody in it. Of each visit stays its shape: the addresses and fields of the program, and in the place of every value a stand-in of the same kind, the same for the same
value. That is all the detector ever looks at. A visit that shows nothing new is not kept. A request that once gave away data and was tried again on two nights running without getting anything is
forgotten: the hole has been closed, and whoever asks so tomorrow is nobody to be afraid of.

*Whoever runs the site* sees everybody, and it is their work. They are known by the role that the database gave them in the morning. Who has become one since the first night is not believed: it may be the attacker of
yesterday, so nothing is learnt from them in either direction until a person has said that it is right.

*What keeps it from learning nonsense* is in `teach`: whatever is learnt, it never catches less than as it was delivered, a request that got nothing is no example of what honest people do, and
nobody whom the judge has cleared would have been moved.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import urllib.parse
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from adf import nested
from adf.addresses import same_page
from adf.features.taught import _SECRET, Taught, kind_of
from adf.protect.breach import Sent, from_log
from adf.protect.learn import Learnt
from adf.protect.lock import Locksmith, keep_locks
from adf.protect.practise import Practice, Sparring
from adf.protect.retest import judge_day
from adf.protect.site import Site
from adf.protect.teach import About, Lesson, Visit, about, first_moved, learn, read, save, site_dialect, verdicts_on, visits
from adf.proxy.trial import staff_in
from adf.schema import Record, RequestBlock, ResponseBlock, SessionBlock

#: So many visits are remembered, and so many nights if nothing like them comes again. A hole is closed if so many nights running nobody gets through it.
MOST, NIGHTS, CLOSED = 600, 60, 2
_STAND_IN = {"{n}": "{}", "{key}": "a{:031x}", "{sql}": "' OR {0}={0}--", "{quote}": "'{}", "{text}": "word {}"}
#: What stands for a name in an address is known as a name.
WORDS = frozenset(_STAND_IN["{text}"].format(n) for n in range(1, 2000))


# -- the shape of a visit ----------------------------------------------------------------------------

def shape(v: Visit, taught: Taught) -> Visit | None:
    """The same visit with nobody in it. None if the detector would see something else in it."""
    numbers: dict[str, int] = {}

    def stand_in(value: str) -> str:
        return _STAND_IN[kind_of(value)].format(numbers.setdefault(value, len(numbers) + 1))

    out = []
    for k, r in enumerate(v.records):
        a, node, parts = r.request, taught.tree, []
        for part in filter(None, a.path.split("/")):
            word = urllib.parse.unquote(part)
            known = word in node and word != "*"
            parts.append(part if known else urllib.parse.quote(stand_in(word), safe=""))
            node = node[word] if known else node.get("*", {})
        path = "/" + "/".join(parts) + ("/" if a.path.endswith("/") and parts else "")
        where = taught.look(a.method, a.path, "").route
        value_of = lambda name, value, where=where: "x" if _SECRET.search(name) else value if value in taught.words.get(f"{where} {name}", ()) else stand_in(value)
        query = urllib.parse.urlencode([(n, value_of(n, x)) for n, x in urllib.parse.parse_qsl(a.query or "", keep_blank_values=True)])
        out.append(replace(r, record_id="", ts=str(k), seq=k, session=SessionBlock(session_id=v.session, request_index=k), features={},
                           request=RequestBlock(method=a.method, path=path, query=query, body=_body(a.body or "", a.content_type or "", value_of), content_type=(a.content_type or "").partition(";")[0]),
                           response=ResponseBlock(status=r.response.status)))
    new = replace(v, records=out)
    same = all(taught.look(x.request.method, x.request.path, x.request.query, x.request.body, x.request.content_type).form == taught.look(y.request.method, y.request.path, y.request.query or "", y.request.body or "", y.request.content_type or "").form
               for x, y in zip(out, v.records, strict=True))
    return new if same else None


def _body(body: str, kind: str, value_of) -> str:
    if not body or "multipart/" in kind:
        return ""
    if "json" in kind or body[:1] in "{[":
        try:
            doc = nested.loads(body)
        except ValueError:
            return value_of("", body)

        def put(x, at: str):
            if isinstance(x, dict):
                return {k: put(y, f"{at}.{k}") for k, y in x.items()}
            if isinstance(x, list):
                return [put(y, f"{at}[]") for y in x]
            return x if x is None or isinstance(x, bool) else value_of(at, str(x))
        return json.dumps(put(doc, ""))
    pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
    return urllib.parse.urlencode([(n, value_of(n, x)) for n, x in pairs]) if pairs else value_of("", body)


# -- what is remembered ------------------------------------------------------------------------------

@dataclass
class Memory:
    night: int = 0
    visits: list[Visit] = field(default_factory=list)
    seen: list[int] = field(default_factory=list)           # the last night on which something like it came
    history: list[dict] = field(default_factory=list)
    until: str = ""                                         # what came later belongs to the next night
    in_vain: dict[str, int] = field(default_factory=dict)   # form of a request -> so many nights running it got nothing
    staff: list[str] | None = None                          # who ran the site when this began, as marks and not as names

    def new_staff(self, now: set, accept: bool = False) -> set:
        """Whoever has become an administrator since. It may be the attacker of yesterday."""
        marks = {hashlib.sha256(f"staff {k}".encode()).hexdigest()[:20]: k for k in now}
        if self.staff is None or accept:
            self.staff = sorted(marks)
        return {k for mark, k in marks.items() if mark not in self.staff}

    def add(self, visits: Iterable[Visit], taught: Taught) -> None:
        there = {self._sign(v, taught): k for k, v in enumerate(self.visits)}
        for v in visits:
            if v.hostile or v.example:
                if (sign := self._sign(v, taught)) in there:
                    self.seen[there[sign]] = self.night
                elif new := shape(v, taught):
                    there[sign] = len(self.visits)
                    self.visits.append(replace(new, session=f"{self.night}-{len(self.visits)}")), self.seen.append(self.night)
        latest = sorted((k for k in range(len(self.visits)) if self.night - self.seen[k] < NIGHTS), key=lambda k: -self.seen[k])
        keep = sorted(k for kind in (True, False) for k in [k for k in latest if self.visits[k].hostile is kind][:MOST // 2])       # nobody pushes the attacks out by coming in a thousand harmless forms
        self.visits, self.seen = [self.visits[k] for k in keep], [self.seen[k] for k in keep]

    @staticmethod
    def _sign(v: Visit, taught: Taught) -> tuple:
        """Two visits teach the same if they asked for the same kinds of things, got something at the same ones, and opened as many different ones."""
        looks = [taught.look(r.request.method, r.request.path, r.request.query or "", r.request.body or "", r.request.content_type or "") for r in v.records]
        many = {route: len({x.target for x in looks if x.route == route}) for route in {x.route for x in looks}}
        return tuple(sorted({(x.form, n in v.harmful, n in v.in_vain) for n, x in enumerate(looks)})), tuple(sorted((r, min(n, 12)) for r, n in many.items())), round(max(v.base, default=0.0), 1)

    def forget(self, vain: set[str], open_: set[str], taught: Taught) -> int:
        """What gave away data once, and on the last nights was asked for in vain."""
        form_of = lambda a: taught.look(a.method, a.path, a.query, a.body, a.content_type).form
        once = {form_of(v.records[n].request) for v in self.visits for n in v.harmful}
        self.in_vain = {form: n for form, n in self.in_vain.items() if form not in open_} | {form: self.in_vain.get(form, 0) + 1 for form in vain & once - open_}
        closed, gone = {form for form, n in self.in_vain.items() if n >= CLOSED}, []
        self.in_vain = {form: n for form, n in self.in_vain.items() if form not in closed}
        for k, v in enumerate(self.visits):
            left = {n for n in v.harmful if form_of(v.records[n].request) not in closed}
            if v.harmful and not left:
                gone.append(k)
            v.harmful = left or v.harmful
        self.visits, self.seen = ([x for k, x in enumerate(xs) if k not in gone] for xs in (self.visits, self.seen))
        return len(gone)

    def save(self, path: Path) -> None:
        doc = {"night": self.night, "until": self.until, "history": self.history, "in_vain": self.in_vain, "staff": self.staff, "seen": self.seen, "visits": [
            {"session": v.session, "base": [round(b, 4) for b in v.base], "harmful": sorted(v.harmful), "in_vain": sorted(v.in_vain), "tried": v.tried,
             "asked": [[(a := r.request).method, a.path, a.query, a.body, a.content_type, r.response.status] for r in v.records]} for v in self.visits]}
        _written(path, json.dumps(doc, ensure_ascii=False) + "\n")

    @classmethod
    def load(cls, path: Path) -> Memory:
        if not path.exists():
            return cls()
        d = json.loads(path.read_text(encoding="utf-8"))
        records = lambda v: [Record(seq=k, ts=str(k), session=SessionBlock(session_id=v["session"], request_index=k), request=RequestBlock(method=m, path=p, query=q, body=b, content_type=c), response=ResponseBlock(status=s))
                             for k, (m, p, q, b, c, s) in enumerate(v["asked"])]
        return cls(d["night"], [Visit(v["session"], records(v), set(v["harmful"]), v["base"], set(v["in_vain"]), v["tried"]) for v in d["visits"]], d["seen"], d["history"], d["until"], d["in_vain"], d["staff"])


# -- one night -------------------------------------------------------------------------------------------

@dataclass
class Tally:
    """What a detector does with these visits."""
    hostile: int = 0
    caught: int = 0
    harmful: int = 0
    answered: int = 0
    cleared: int = 0
    moved: int = 0

    @classmethod
    def of(cls, visits: Iterable[Visit], taught: Taught | None, w) -> Tally:
        out = cls()
        for v in visits:
            at = first_moved(v, taught, w)
            if v.hostile:
                out.hostile, out.caught = out.hostile + 1, out.caught + (at is not None)
                out.harmful, out.answered = out.harmful + len(v.harmful), out.answered + sum(at is None or n < at for n in v.harmful)
            elif v.example:
                out.cleared, out.moved = out.cleared + 1, out.moved + (at is not None)
        return out

    def no_worse(self, other: Tally) -> bool:
        """First of all nobody is moved without reason, then more are caught, then sooner."""
        return (self.moved, -self.caught, self.answered) <= (other.moved, -other.caught, other.answered)


@dataclass
class Night:
    lesson: Lesson                  # the detector from tomorrow on
    today: Tally                    # what the one of today did, before it learnt
    before: Tally                   # the old one on all that is known now
    after: Tally                    # and the new one
    taken: bool
    forgotten: int = 0
    remembered: int = 0
    practice: list[str] = field(default_factory=list)
    new_staff: int = 0

    def lines(self) -> list[str]:
        t = self.today
        out = [f"Today's detector: {t.caught} of {t.hostile} visitors who got data of others would have been moved, and {t.moved} of {t.cleared} who got none.",
               f"On everything it knows now: {self.before.caught} of {self.before.hostile} before tonight, {self.after.caught} of {self.after.hostile} after it; harmful requests answered {self.before.answered}, now {self.after.answered} of {self.after.harmful}."]
        out = [*self.practice, *out]
        out += [f"{self.forgotten} remembered visits were forgotten: what they had asked for gives away nothing any more."] if self.forgotten else []
        out += [f"{self.new_staff} accounts run the site that did not when this began. Nothing was learnt from what they did. If they are right, say so once: --new-staff-is-right."] if self.new_staff else []
        return [*out, "The new detector is taken." if self.taken else "The new one would have done worse, so the old one stays.", f"Remembered: the shapes of {self.remembered} visits, and nobody's data."]


def night(memory: Memory, today: list[Visit], practice: list[Visit], known: About, *, in_vain: Iterable = (), old: tuple[Taught, np.ndarray] | None = None) -> Night:
    """All that is decided in a night. It neither reads nor writes a file. `in_vain`: what was asked for on the copies tonight and got nothing."""
    memory.night += 1
    known = replace(known, names=known.names | WORDS)
    first, w = old or (None, None)
    marked = Tally.of(today, first, w)
    everybody = [*today, *practice, *memory.visits]
    shapes, _ = learn(everybody, known)                         # the addresses and fields, for all that follows
    asked = lambda r: shapes.look(r.method, r.path, r.query or "", r.body or "", getattr(r, "kind", "") or getattr(r, "content_type", "") or "").form
    forgotten = memory.forget({asked(s) for s in in_vain}, {asked(v.records[n].request) for v in [*today, *practice] for n in v.harmful}, shapes)
    everybody = [*today, *practice, *memory.visits]
    taught, weights = learn(everybody, known)
    before, after = Tally.of(everybody, first, w), Tally.of(everybody, taught, weights)
    taken = after.no_worse(before)
    memory.add([*today, *practice], taught)
    if not taken:
        taught, weights = first, w
    taught, weights = taught or Taught(), np.zeros(2) if weights is None else weights
    lesson = Lesson(taught, (round(float(weights[0]), 6), round(float(weights[1]), 6)), sum(v.hostile for v in everybody), sum(not v.hostile for v in everybody))
    out = Night(lesson, marked, before, after, taken, forgotten, len(memory.visits))
    memory.history.append({"night": memory.night, "taken": taken, "forgotten": forgotten, "remembered": len(memory.visits), "weights": list(lesson.weights), "today": asdict(marked), "after": asdict(after)})
    return out


def begun(folder: Path) -> bool:
    return (folder / "memory.json").exists()


def begin(now: Site, folder: Path) -> None:
    """The first day begins now, with these data."""
    memory = Memory(until=datetime.now(UTC).isoformat())
    if not now.server:
        with tempfile.TemporaryDirectory(prefix="adf-grow-") as d:
            now.snapshot(Path(d) / "now.sqlite")
            _kept(Path(d) / "now.sqlite", folder / "then.sqlite")
    memory.save(folder / "memory.json")


def tonight(site: Site, now: Site, learnt: Learnt, folder: Path, logs: Iterable[Path], *, seed: int, settings: dict[str, str] | None = None, not_hostile: Iterable[str] = (), practise: bool = True,
            staff_words: str = "", accept_staff: bool = False, may: str = "", locks: bool = False, say=print) -> Night | None:
    """One night, with everything it reads and writes. `site` has the data as they were when the log begins, `now` as they are."""
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    memory, logs, until = Memory.load(folder / "memory.json"), list(logs), datetime.now(UTC).isoformat()
    with tempfile.TemporaryDirectory(prefix="adf-grow-") as d:
        now.snapshot(Path(d) / "now.sqlite")                            # tomorrow's log begins with these data
        records, dialect = [r for r in read(logs) if memory.until < r.ts <= until], site_dialect(learnt.finish())
        everybody = lambda **more: _since(from_log(logs, everybody=True, **more), {r.session.session_id for r in records}, memory.until, until, learnt)
        if not (sent := everybody(moved_too=True)):
            say("Nobody was there.")
            return None
        with ThreadPoolExecutor(2) as pool:
            judge = judge_day(site, learnt, sent, seed=seed, settings=settings, may=may, staff=staff_words)
            judging = pool.submit(judge.judge)
            partner = (Locksmith if locks else Sparring)(site, learnt, everybody(), Path(d) / "practice", seed=seed + 1, settings=settings, not_hostile=not_hostile, may=may, staff=staff_words, say=say)
            sparring = pool.submit(lambda: partner.practise(dialect)) if practise else None
            verdicts, own = judging.result(), sparring.result() if sparring else Practice()
        site.snapshot(Path(d) / "then.sqlite")
        with contextlib.closing(sqlite3.connect(Path(d) / "then.sqlite")) as conn:
            staff = staff_in(conn, judge.plan, staff_words)             # as it was in the morning: whoever makes themselves one during the day is none
        new = memory.new_staff(staff, accept_staff)
        whose = {v.session: set(judge.accounts.get(v.session, ())) for v in verdicts}
        for v in verdicts:                                              # it is their work to see everybody
            if v.session in set(not_hostile) or whose[v.session] & (staff - new):
                v.allowed()
        verdicts = [v for v in verdicts if not whose[v.session] & new]  # and from these nothing is learnt either way
        looked, vain = {(s.session, s.at) for s in sent}, verdicts_on(sent, verdicts, "in_vain")
        for r in records:                                               # what only the decoy answered is an example of nothing
            if r.session.session_id in vain and (r.session.session_id, r.ts) not in looked:
                vain[r.session.session_id].add(r.ts)
        known = about(learnt, Path(d) / "then.sqlite", Path(d) / "now.sqlite")
        out = night(memory, visits(records, verdicts_on(sent, verdicts), dialect, vain, moved_too=True), own.visits, replace(known, names=known.names | own.names), in_vain=own.in_vain, old=current(folder / "taught.json"))
        memory.until = until
        out.practice = own.lines() if practise else []
        out.new_staff = len(new)
        put(out.lesson, folder / "taught.json")
        if locks and practise:
            out.practice += keep_locks(partner, folder).lines()
        memory.save(folder / "memory.json")
        if not now.server:
            _kept(Path(d) / "now.sqlite", folder / "then.sqlite")
    return out


def _since(sent: list[Sent], there: set[str], since: str, until: str, learnt: Learnt) -> list[Sent]:
    """Whoever was still there after the last night brings their sign-in along, or nobody would know who they are."""
    path = (learnt.login or {}).get("path")
    return [s for s in sent if s.session in there and s.at <= until and (s.at > since or s.method == "POST" and same_page(s.path, path))]


def current(path: Path) -> tuple[Taught, np.ndarray] | None:
    """The detector as it was taught last, from its file."""
    if not path.exists():
        return None
    from adf.features.taught import HARM, TARGETS
    from adf.meter import DualMeter
    from adf.meter.meter import MALICE_FEATURES
    meter = DualMeter.load(path)
    return Taught.load(path), np.array([meter.malice.weights[MALICE_FEATURES.index(x)] for x in (HARM, TARGETS)])


def put(lesson: Lesson, path: Path) -> None:
    """In one step, since a proxy may be reading it. The one before stays beside it."""
    new = path.with_suffix(".new")
    save(lesson, new)
    new.chmod(0o600)
    if path.exists():
        path.with_suffix(".before").write_bytes(path.read_bytes())
        path.with_suffix(".before").chmod(0o600)
    os.replace(new, path)


def _kept(database: Path, path: Path) -> None:
    """A backup of the application's data. It is as confidential as they are, and is replaced every night."""
    path.touch(0o600)
    path.chmod(0o600)
    new = path.with_suffix(".new")
    new.unlink(missing_ok=True)
    new.touch(0o600)
    with open(database, "rb") as f, open(new, "wb") as g:
        shutil.copyfileobj(f, g)
    os.replace(new, path)


def _written(path: Path, text: str) -> None:
    new = path.with_suffix(".new")
    with open(new, "w", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(text)
    os.replace(new, path)
