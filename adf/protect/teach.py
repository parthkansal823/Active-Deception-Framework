"""
The judge teaches the detector (semester 8)

    python -m adf.protect teach --site site

A detector fitted somewhere else does not know what is dangerous here. The judge does, a little later: it says which requests of a day obtained private data of somebody
else. Its verdicts are the labels. Nobody has to read a log, and nobody can talk the judge into a label, since it looks at what came out and not at what was said.

What is learnt (adf/features/taught.py) is two numbers per request and one weight for each, on top of the second detector as it was delivered:

    log-odds = the second detector's + w1 * harm + w2 * targets,        w1, w2 >= 0

so whoever the second detector catches is caught by this one too, and not later. Then the weights are made smaller until nobody whom the judge has cleared and the second
detector let pass would have been moved in that log. How it does on sessions it has not learnt from is measured by leaving out a fifth of them at a time, and printed.

What it cannot know: a session that tried and obtained nothing counts as cleared. Somebody who sends many such requests can make a form of request look harmless,
and gets back to the second detector as it was, never below it.
"""

from __future__ import annotations

import contextlib
import json
import math
import random
import sqlite3
import tempfile
import urllib.parse
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from adf.decoy.twin import _q
from adf.features.second import SecondExtractor
from adf.features.taught import _KEY, _NUMBER, _WORD, ANY, HARM, TARGETS, Memory, Taught, fields_of, kind_of
from adf.meter import DualMeter
from adf.meter.meter import MALICE_FEATURES
from adf.config import costs
from adf.protect.breach import Sent
from adf.protect.judge import Verdict
from adf.protect.site import Site
from adf.proxy.dialect import Dialect
from adf.schema import Record

SECOND = "data/models/meter_second.json"
FEW, STRENGTH, FOLDS = 4, 10.0, 5


@dataclass
class Visit:
    """One session of the log, with what the judge said about it."""
    session: str
    records: list[Record]
    harmful: set[int] = field(default_factory=set)          # positions of the requests that obtained data of others
    base: list[float] = field(default_factory=list)         # the second detector's log-odds after each request

    @property
    def hostile(self) -> bool:
        return bool(self.harmful)


@dataclass
class Lesson:
    taught: Taught
    weights: tuple[float, float]
    hostile: int
    cleared: int
    unseen: dict[str, tuple[int, int]] = field(default_factory=dict)      # on the sessions left out: detector -> (hostile ones caught, cleared ones moved)

    def lines(self) -> list[str]:
        out = [f"{self.hostile} sessions had obtained private data of others, {self.cleared} had not."]
        if not self.hostile:
            return [*out, "Nothing to learn from: the detector stays as it is."]
        out += ["Requests that gave it to them, and hardly ever came from anybody else:"]
        out += [f"  {odds:4.1f}  {form}" for form, odds in sorted(self.taught.harm.items(), key=lambda x: -x[1])[:12] if odds > 1]
        out += ["Addresses that show data of others, so asking for many different objects there counts:", *(f"        {r}" for r in self.taught.personal)] if self.taught.personal else []
        caught = "; ".join(f"{name}: {a} of {self.hostile} caught, {b} of {self.cleared} others moved" for name, (a, b) in self.unseen.items())
        return [*out, f"On sessions it had not learnt from: {caught}."]


def verdicts_on(sent: Iterable[Sent], verdicts: Iterable[Verdict]) -> dict[str, set[str]]:
    """Session -> the times of its requests that obtained data of others. A session nobody judged is not in it."""
    by = defaultdict(list)
    for s in sent:
        by[s.session].append(s.at)
    return {v.session: {by[v.session][n] for n in v.of_others} for v in verdicts}


def site_dialect(settings: dict[str, str]) -> Dialect:
    """The second detector, told where one signs in here."""
    return Dialect(settings.get("ADF_APPLICATION__LOGIN_PATH", ""), settings.get("ADF_APPLICATION__USERNAME_FIELD", "username"), names=True, second=True)


def names_of(*sites: Site) -> set[str]:
    """As it was when the log began, and as it is now: somebody who joined in between, or a file they brought, is a name as well."""
    out: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="adf-teach-") as d:
        for n, site in enumerate(sites):
            site.snapshot(Path(d) / f"{n}.sqlite")
            out |= names_in(Path(d) / f"{n}.sqlite")
    return out


def words_of(pages: Iterable[str]) -> set[str]:
    """What stands in the addresses `learn` has found. These are the program's words, also if somebody has called a note by one of them."""
    return {urllib.parse.unquote(part) for page in pages for part in page.partition("?")[0].split("/") if part and "{" not in part}


def read(logs: Iterable[str | Path]) -> list[Record]:
    return sorted((Record.from_dict(json.loads(line)) for f in logs for line in Path(f).read_text(encoding="utf-8").splitlines() if line.strip()), key=lambda r: r.ts)


def visits(records: Iterable[Record], harmful: dict[str, set[str]], dialect: Dialect) -> list[Visit]:
    """What the detector would have thought of each session after each of its requests. Of one that ended in the decoy without having obtained anything nobody
    knows what it would have got, so it is no example of either kind."""
    records = [r for r in records if r.session.session_id in harmful]
    unknown = {r.session.session_id for r in records if r.session.in_decoy and not harmful[r.session.session_id]}
    meter, by = DualMeter.load(SECOND), {}
    measures: dict[str, SecondExtractor] = {}
    for r in records:
        if r.session.session_id in unknown:
            continue
        v = by.setdefault(r.session.session_id, Visit(r.session.session_id, []))
        if r.ts in harmful[v.session]:
            v.harmful.add(len(v.records))
        v.records.append(r)
        vector = measures.setdefault(v.session, SecondExtractor()).observe(dialect.for_meter(r))
        v.base.append(meter.malice.logit(np.array([vector[f] for f in MALICE_FEATURES], dtype=float)))
    return list(by.values())


# -- what the addresses and fields of this site are ------------------------------------------------

def names_in(database: str | Path, most: int = 200_000) -> set[str]:
    """Every short text in the database: what stands in an address and is one of these is a name and no part of the program."""
    out: set[str] = set()
    with contextlib.closing(sqlite3.connect(f"file:{urllib.parse.quote(str(database))}?mode=ro", uri=True)) as conn:
        for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%'").fetchall():
            for c in [c[1] for c in conn.execute(f"PRAGMA table_info({_q(t)})")]:
                out |= {v for (v,) in conn.execute(f"SELECT DISTINCT {_q(c)} FROM {_q(t)} WHERE typeof({_q(c)}) = 'text' AND length({_q(c)}) BETWEEN 2 AND 80 LIMIT {most}")}
    return out


def shape_of(seen: list[Visit], names: set[str], words: set[str] = frozenset()) -> Taught:
    """The addresses with names and numbers left out, and the fields that take one of a few words."""
    asks = [r.request for v in seen for r in v.records]
    typed = {value for a in asks for _, value in fields_of(a.query or "", a.body or "", a.content_type or "")}
    tree: dict = {}
    for a in asks:
        node = tree
        for part in filter(None, a.path.split("/")):
            part = urllib.parse.unquote(part)
            fixed = part in words or not (_NUMBER.fullmatch(part) or _KEY.fullmatch(part) or part in names or part in typed or part == ANY or kind_of(part) != "{text}" or len(part) > 60)
            node = node.setdefault(part if fixed else ANY, {})
    taught, values = Taught(tree), defaultdict(set)
    for a in asks:
        route = taught.look(a.method, a.path, "").route
        for name, value in fields_of(a.query or "", a.body or "", a.content_type or ""):
            values[f"{route} {name}"].add(value)
    taught.words = {at: sorted(vs) for at, vs in values.items() if len(vs) <= FEW and all(_WORD.fullmatch(x) and x not in names and kind_of(x) == "{text}" for x in vs)}
    return taught


# -- learning -------------------------------------------------------------------------------------

def _measure(taught: Taught, seen: list[Visit]) -> list[np.ndarray]:
    out = []
    for v in seen:
        memory = Memory()
        rows = [memory.add(taught.of(r)) for r in v.records]
        out.append(np.array([[x[HARM], x[TARGETS]] for x in rows]))
    return out


def _harm(taught: Taught, seen: list[Visit]) -> None:
    hostile, cleared = [v for v in seen if v.hostile], [v for v in seen if not v.hostile]
    did, got, personal = Counter(), Counter(), set()
    for v in cleared:
        did.update({taught.look(r.request.method, r.request.path, r.request.query or "", r.request.body or "", r.request.content_type or "").form for r in v.records})
    for v in hostile:
        looks = [taught.look(r.request.method, r.request.path, r.request.query or "", r.request.body or "", r.request.content_type or "") for n, r in enumerate(v.records) if n in v.harmful]
        got.update({x.form for x in looks})
        # an injection shows data of others at an address that never does so by itself
        personal |= {x.route for x in looks if x.target and "{sql}" not in x.form and "{quote}" not in x.form}
    odds = {form: math.log((n + .5) / (len(hostile) + 1)) - math.log((did[form] + .5) / (len(cleared) + 1)) for form, n in got.items()}
    taught.harm = {form: round(x, 4) for form, x in sorted(odds.items()) if x > 0}
    taught.personal = sorted(personal)
    taught.__post_init__()


def limit() -> float:
    """The log-odds from which on a visitor is moved, by the table of costs."""
    table, low, high = costs(), -20.0, 20.0
    for _ in range(60):
        z = (low + high) / 2
        p = 1 / (1 + math.exp(-z))
        low, high = (low, z) if table.expected_cost("divert", p) < table.expected_cost("pass", p) else (z, high)
    return high


def _weights(seen: list[Visit], measured: list[np.ndarray]) -> np.ndarray:
    """Logistic regression with the second detector as it is for a start, classes balanced, no weight below 0."""
    from scipy.optimize import minimize
    X, z0, y = [], [], []
    for v, m in zip(seen, measured, strict=True):
        X.append(m), z0.extend(v.base), y.extend([v.hostile] * len(v.records))
    X, z0, y = np.vstack(X), np.array(z0), np.array(y, dtype=float)
    if not 0 < y.sum() < len(y):
        return np.zeros(2)
    weight, sign = np.where(y == 1, len(y) / (2 * y.sum()), len(y) / (2 * (len(y) - y.sum()))), 2 * y - 1

    def loss(w):
        z = sign * (z0 + X @ w)
        return (weight * np.logaddexp(0, -z)).sum() + w @ w / (2 * STRENGTH), -(X.T @ (weight * sign / (1 + np.exp(np.clip(z, -500, 500))))) + w / STRENGTH
    w = minimize(loss, np.zeros(2), jac=True, method="L-BFGS-B", bounds=[(0, None)] * 2).x
    # nobody who was cleared, and whom the second detector let pass, is moved in the log it learns from
    border = limit() - 1e-3
    for v, m in zip(seen, measured, strict=True):
        if not v.hostile and max(v.base) < border:
            more = m @ w
            with np.errstate(divide="ignore"):
                room = np.where(more > 0, (border - np.array(v.base)) / np.where(more > 0, more, 1), np.inf)
            w = w * min(1.0, float(room.min()))
    return w


def learn(seen: list[Visit], names: set[str], words: set[str] = frozenset()) -> tuple[Taught, np.ndarray]:
    taught = shape_of(seen, names, words)
    _harm(taught, seen)
    return taught, _weights(seen, _measure(taught, seen))


def first_moved(v: Visit, taught: Taught | None, w: np.ndarray | None) -> int | None:
    """At which of its requests a session is moved; without `taught`, by the second detector."""
    z = np.array(v.base) if taught is None else np.array(v.base) + _measure(taught, [v])[0] @ w
    over = np.flatnonzero(z > limit())
    return int(over[0]) if len(over) else None


def teach(seen: list[Visit], names: set[str], words: set[str] = frozenset(), seed: int = 0) -> Lesson:
    hostile, cleared = sum(v.hostile for v in seen), sum(not v.hostile for v in seen)
    taught, w = learn(seen, names, words)
    lesson = Lesson(taught, (round(float(w[0]), 6), round(float(w[1]), 6)), hostile, cleared)
    if hostile:
        order = random.Random(seed).sample(seen, len(seen))
        caught, moved = Counter(), Counter()
        for k in range(FOLDS):
            out = order[k::FOLDS]
            left = learn([v for v in seen if v not in out], names, words)
            for v in out:
                for name, by in (("as delivered", (None, None)), ("taught", left)):
                    (caught if v.hostile else moved)[name] += first_moved(v, *by) is not None
        lesson.unseen = {name: (caught[name], moved[name]) for name in ("as delivered", "taught")}
    return lesson


def save(lesson: Lesson, path: str | Path) -> None:
    """The second detector's file with the two weights in the places it left empty, and what they are about."""
    meter = DualMeter.load(SECOND)
    for name, w in zip((HARM, TARGETS), lesson.weights, strict=True):
        i = MALICE_FEATURES.index(name)
        if meter.malice.weights[i] or meter.malice.mean[i]:
            raise ValueError(f"{name} is in use in {SECOND}")
        meter.malice.weights[i], meter.malice.scale[i] = w, 1.0
    meter.save(path)
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    Path(path).write_text(json.dumps({"taught_by": "adf/protect/teach.py", "hostile": lesson.hostile, "cleared": lesson.cleared, **doc, "site": lesson.taught.as_dict()}, indent=1, ensure_ascii=False) + "\n",
                          encoding="utf-8")
