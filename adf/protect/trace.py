"""
This file was found somewhere. Who of the visitors had it? (semester 8)

    python -m adf.protect trace --site site --leak found.csv --database <a backup from the start of those days>

Three things are said about it. Whose private data is in it. Whether it is real, or what own view has invented for these people: invented data never was anybody's, and proves that it went out through
the guard. And which visitors in the log had got ALL of it. For that the judge and the breach report are asked again, so what somebody read one yes or no at a time counts like what stood on a page.

If several had it, the one who had little else comes first: whoever takes three people and publishes three is a better explanation than whoever has taken nine hundred and publishes just these. If nobody had
all of it, the fewest who had it together are named. If nobody had it at all, it did not come from these visitors: a backup, somebody who works there, or days this log does not know.

Having had it is not having published it. Two people can have the same, and this says so. And a real address or name is known to other sites too, so real data alone does not prove that a file comes from
here: addresses in it that nobody here has are counted. Invented people exist nowhere else.

Closest: Papadimitriou and Garcia-Molina (IEEE TKDE 2011), who hand data out to known partners, know what each was given, and ask the same question. Here nobody was given anything: what a visitor has
obtained has to be found out from what they asked.
"""

from __future__ import annotations

import contextlib
import hashlib
import html
import json
import math
import os
import re
import sqlite3
import tempfile
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from adf.decoy import twin
from adf.decoy.twin import Plan
from adf.protect.breach import Investigation, Sent, investigate
from adf.protect.judge import Judge
from adf.protect.learn import Learnt, People
from adf.protect.site import Site

#: A person, and one column of theirs.
Piece = tuple[object, str]
_SHOWN = "shown"
_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@dataclass
class Suspect:
    session: str
    began: str
    accounts: list[str]
    had: set[Piece]                         # of what is in the file
    people: int                             # of how many people they had got just these columns, in the file or not
    chance: float = 0.0


@dataclass
class Trace:
    real: set[Piece] = field(default_factory=set)
    invented: set[Piece] = field(default_factory=set)
    since: str = ""                         # from when on the invented ones were shown ...
    until: str = ""                         # ... and until when
    called: dict = field(default_factory=dict)
    suspects: list[Suspect] = field(default_factory=list)       # each of them had all of it
    together: list[Suspect] = field(default_factory=list)       # or, if nobody had: the fewest who had it between them
    parts: list[Suspect] = field(default_factory=list)          # or, if they had not even together: who had some of it. Need not mean anything
    nobody: set[Piece] = field(default_factory=set)             # what no visitor had
    not_looked_at: int = 0
    strangers: int = 0                      # mail addresses in the file that are nobody's here

    @property
    def pieces(self) -> set[Piece]:
        return self.real | self.invented

    def lines(self) -> list[str]:
        if not self.pieces:
            return ["Nothing private of anybody on this site is in the file. (Values shorter than five letters, numbers, and what several people have in common are not looked for.)"]
        who = lambda pieces: {k for k, _ in pieces}
        people = lambda pieces: f"{len(who(pieces))} {'people' if len(who(pieces)) != 1 else 'person'}"
        out = [f"In the file: {', '.join(sorted({c for _, c in self.pieces}))} of {people(self.pieces)}."]
        out += [f"  {self.called.get(k, k)}" for k in sorted(who(self.pieces), key=str)[:20]] + (["  ..."] if len(who(self.pieces)) > 20 else [])
        if self.invented:
            out.append(f"\nINVENTED: what it says of {people(self.invented)} was made up by own view. It never was anybody's, and it was shown to visitors only, from {_when(self.since)}{f' until {_when(self.until)}' if self.until else ' on'}.")
        if self.real:
            out.append(f"\nREAL: what it says of {people(self.real)}." + (" Own view shows visitors nothing of that, so this part was taken before it was there, or not through the site." if self.invented else ""))
            if self.strangers:
                out.append(f"  There are {self.strangers} mail addresses in it that nobody here has. If that is most of them, it is another site's file, and our people are in it because they are there as well.")
        if self.suspects:
            out.append(f"\n{'ONE VISITOR HAD' if len(self.suspects) == 1 else f'{len(self.suspects)} VISITORS HAD, EACH OF THEM,'} all of it:")
            out += [self._one(s) + (f". By how little else they had: {s.chance:.0%}" if len(self.suspects) > 1 else "") for s in self.suspects]
        elif self.together:
            out.append("\nNobody had all of it. These had it between them:")
            out += [f"{self._one(s)}. {len(s.had)} of the {len(self.pieces)} entries" for s in self.together]
        if self.nobody:
            out.append(f"\nNO VISITOR had what the file says of {people(self.nobody)}. It came another way: a backup, somebody who works there, or days that are not in this log.")
            if self.parts:
                out.append("Whoever had that may have had the rest as well. These visitors had some of the rest, which need not mean anything:")
                out += [f"{self._one(s)}. {len(s.had)} of the {len(self.pieces)} entries" for s in self.parts]
        if self.not_looked_at:
            out.append(f"\nNOT LOOKED AT: {self.not_looked_at} more visitors who had got data of others (--most).")
        return [*out, "", "Having had it is not having published it. Look at the visitor before anything is said about them. Whoever is allowed to see other people's data is named here too."]

    def _one(self, s: Suspect) -> str:
        return f"  session {s.session}, {_when(s.began)}, {'signed in as ' + ', '.join(s.accounts) if s.accounts else 'never signed in'}: had this of {s.people} people"


def _when(at: str) -> str:
    return at[:16].replace("T", " ")


# -- what own view has invented -------------------------------------------------------------

def remember(folder: Path, plan: Plan, seed: int) -> Path:
    """What `serve` is about to show instead of the real values, and of whom. The next `serve` invents other ones, so every one of them is kept."""
    people = People(folder / "twin" / "twin.sqlite", plan, seed)
    with contextlib.closing(sqlite3.connect(f"file:{folder / 'twin' / 'source.sqlite'}?mode=ro", uri=True)) as conn:     # a word that was handed round is nobody's, also where it has come to stand once only
        words = {(t.name, c): {twin._in_json(v) for (v,) in conn.execute(f"SELECT DISTINCT {twin._q(c)} FROM {twin._q(t.name)}")} for t in plan.tables.values() for c, kind in t.kinds.items() if kind == "mixed"}
    of = {v: sorted({(who, f"{t}.{c}") for t, c, r in cells if (who := people.owner.get(t, {}).get(r)) is not None and plan.tables[t].kinds[c] != "path" and v not in words.get((t, c), ())}, key=str)
          for v, cells in people.of_value.items()}
    (folder / _SHOWN).mkdir(mode=0o700, exist_ok=True)
    pictures = {_sha(content): [(people.owner.get(t, {}).get(r), f"{t}.{c}")] for content, (t, c, r) in people.files.items() if people.owner.get(t, {}).get(r) is not None}
    out = folder / _SHOWN / f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H-%M-%S.%f')}.json"
    with open(out, "w", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:       # it says which key belongs to whom
        json.dump({"since": datetime.now(timezone.utc).isoformat(), "of": {v: x for v, x in of.items() if x}, "files": pictures}, f)
    return out


# -- reading the file --------------------------------------------------------------------------

@dataclass
class Known:
    """What is private on this site, and whose. Not where a picture lies: that address says nothing about anybody."""
    of: dict[str, set[Piece]]
    called: dict
    files: dict[str, Piece] = field(default_factory=dict)       # what somebody has uploaded, by its hash

    @property
    def called_so(self) -> set[str]:
        """Names and addresses, also those that everybody may see."""
        return {v for name in self.called.values() for v in name.split(" / ")}

    @classmethod
    def on(cls, site: Site, learnt: Learnt, *, seed: int) -> Known:
        x, of = Investigation(site, learnt, [], seed=seed, times=1), defaultdict(set)
        with tempfile.TemporaryDirectory(prefix="adf-trace-") as d:
            x.folder = Path(d)
            x._read()
        for v, cells in x.people.of_value.items():
            of[v] |= {(x.unit_of[c], f"{c[0]}.{c[1]}") for c in cells if c in x.unit_of and x.plan.tables[c[0]].kinds[c[1]] != "path"}
        return cls({v: whose for v, whose in of.items() if whose}, {k: x._called(k) for k in {k for whose in of.values() for k, _ in whose} | x.names.keys()},
                   {_sha(content): (x.unit_of[c], f"{c[0]}.{c[1]}") for content, c in x.people.files.items() if c in x.unit_of})


def _values_in(text: str, of: dict[str, set[Piece]]) -> list[set[Piece]]:
    lower: dict[str, set[Piece]] = defaultdict(set)
    for v, whose in of.items():
        lower[v.lower()] |= whose
    return [lower[v] for v in set(twin._any_of(lower).findall(twin._both_ways(html.unescape(text)).lower()))]


def pieces_in(text: str, of: dict[str, set[Piece]]) -> set[Piece]:
    """Whose values stand in a text. Capitals do not count: such files have often been tidied. A value several people have in common only counts for those who are in the file anyway."""
    found = _values_in(text, of)
    sure = {p for whose in found if len({k for k, _ in whose}) == 1 for p in whose}
    return sure | {p for whose in found for p in whose if p[0] in {k for k, _ in sure}}


def look(leak: str, known: Known, shown: Iterable[Path] = (), files: Iterable[bytes] = ()) -> Trace:
    """Whose data it is, and whether it is real. `shown`: what `remember` has written. `files`: pictures and the like that were found with it."""
    hashes = {_sha(content) for content in files}
    out, invented, shown = Trace(pieces_in(leak, known.of) | {known.files[h] for h in hashes & known.files.keys()}), [], sorted(shown)
    for f in shown:
        x = json.loads(Path(f).read_text(encoding="utf-8"))
        invented.append((x["since"], pieces_in(leak, {v: {(k, c) for k, c in whose} for v, whose in x["of"].items() if v not in known.of})
                         | {(k, c) for h in hashes & x.get("files", {}).keys() - known.files.keys() for k, c in x["files"][h]}))
    if invented:                                    # the ones whose values are in the file
        n = max(range(len(invented)), key=lambda i: len(invented[i][1]))
        out.since, out.invented = invented[n]
        out.until = invented[n + 1][0] if n + 1 < len(invented) else ""
    out.called = {k: known.called.get(k, str(k)) for k, _ in out.pieces}
    ours = {v.lower() for v in known.of} | {v.lower() for v in known.called_so} | {v.lower() for f in shown for v in json.loads(Path(f).read_text(encoding="utf-8"))["of"]}
    out.strangers = len({m.lower() for m in _MAIL.findall(leak)} - ours)
    out.nobody = out.pieces
    return out


# -- what the visitors had -----------------------------------------------------------------------

@dataclass
class Visitor:
    session: str
    began: str
    ended: str
    accounts: list[str]
    got: set[Piece]
    all_of: set = field(default_factory=set)        # their own accounts, and people of whom it is not certain what it was

    def had(self, pieces: set[Piece]) -> set[Piece]:
        return {p for p in pieces if p in self.got or p[0] in self.all_of}


def visitors(site: Site, learnt: Learnt, sent: list[Sent], known: Known, *, seed: int, most: int = 50) -> tuple[list[Visitor], int]:
    """Everybody who had got something of others, and how many more there were."""
    by: dict[str, list[Sent]] = defaultdict(list)
    for s in sent:
        by[s.session].append(s)
    judge = Judge(site, learnt, sent, seed=seed)
    hostile = sorted((v for v in judge.judge() if v.hostile), key=lambda v: -len(v.of_others))
    with ThreadPoolExecutor(2) as pool:             # each of them has copies of its own
        found = list(pool.map(lambda x: investigate(site, learnt, by[x[1].session], seed=seed + 1 + x[0]), enumerate(hostile[:most])))
    # A breach report begins each time with the database of the morning. What was changed during the day, whoever came later has not seen as it had been: the judge made all requests again in their order
    stood = dict(known.of)
    for piece, v in judge.stand_ins.items():
        stood[v] = stood.get(v, set()) | {piece}
    of_text = {p for whose in known.of.values() for p in whose}
    out = []
    for v, b in zip(hostile, found, strict=False):
        said = "\n".join(twin.words_of(r) for s, r in zip(sent, judge.pages, strict=True) if s.session == v.session and r.status_code < 400)
        seen = {p for whose in _values_in(said, stood) for p in whose}
        got = {p for x in b.people for c in x.plain if (p := (x.key, c)) in seen or p not in of_text}
        got |= {(p.key, c) for p in b.people for c in p.hidden_in} | {(k, c) for k, columns in b.outside.items() for c in columns}
        all_of = {k for k, name in known.called.items() if name in b.own} | {p.key for p in b.people if p.hidden and not p.hidden_in}
        out.append(Visitor(v.session, by[v.session][0].at, by[v.session][-1].at, v.accounts, got, all_of))
    return out, len(hostile) - len(found)


def settle(t: Trace, there: list[Visitor], more: int = 0) -> Trace:
    """Who had it: everybody who had all of it, else the fewest who had it together."""
    t.suspects, t.together, t.parts, t.nobody, t.not_looked_at = [], [], [], set(t.pieces), more
    if not t.pieces:
        return t
    if not t.real:                                  # whoever was there while these were shown
        there = [v for v in there if v.ended >= t.since and (not t.until or v.began < t.until)]
    columns, n = {c for _, c in t.pieces}, len({k for k, _ in t.pieces})
    has = [Suspect(v.session, v.began, v.accounts, had, len({k for k, c in v.got if c in columns} | {k for k, _ in had})) for v in there if (had := v.had(t.pieces))]
    t.suspects = [s for s in has if s.had == t.pieces]
    if t.suspects:
        # as if the file had been picked at random from what they had: one over the ways to pick n people of so many
        ways = {s.session: math.lgamma(s.people + 1) - math.lgamma(n + 1) - math.lgamma(s.people - n + 1) for s in t.suspects}
        fits = {k: math.exp(min(ways.values()) - w) for k, w in ways.items()}
        for s in t.suspects:
            s.chance = fits[s.session] / sum(fits.values())
        t.suspects.sort(key=lambda s: (-s.chance, s.began, s.session))
        t.nobody = set()
        return t
    while t.nobody and (best := max(has, key=lambda s: (len(s.had & t.nobody), -s.people, s.session), default=None)) and best.had & t.nobody:
        t.together.append(best)
        t.nobody = t.nobody - best.had
    if t.nobody:                                    # there is somebody else who had this, and who may have had all of it
        t.together, t.parts = [], t.together
    return t


def read_leak(found: Path) -> tuple[str, list[bytes]]:
    """What was found, as text and as files: a table, JSON, a page, SQL, an SQLite database, a picture, or a folder with any of these."""
    files = [f for f in sorted(Path(found).rglob("*")) if f.is_file()] if Path(found).is_dir() else [Path(found)]
    contents = [f.read_bytes() for f in files]
    return "\n".join(_text(f, content) for f, content in zip(files, contents, strict=True)), contents


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _text(file: Path, content: bytes) -> str:
    if content.startswith(b"SQLite format 3\0"):
        with contextlib.closing(sqlite3.connect(f"file:{file}?mode=ro", uri=True)) as conn:
            return "\n".join(str(v) for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall() for row in conn.execute(f"SELECT * FROM {twin._q(t)}") for v in row if v is not None)
    return content.decode("utf-16" if content[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
