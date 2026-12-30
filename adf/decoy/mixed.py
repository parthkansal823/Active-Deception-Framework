"""
Values that several people share (semester 8). Off unless a column is declared `mixed`: `python -m adf.protect learn --mix`.

The twin replaces what only one row holds, and leaves alone what several rows hold, because such a value names nobody (adf/decoy/twin.py). But beside the number
of its row it still says something: "patient 3 has asthma" stayed true in the twin, with an invented name next to it. Whoever knows from elsewhere who patient 3
is has learnt it. (Found on 2026-12-30, when the demonstration showed both answers side by side.)

In a column declared `mixed`, everybody has a table of their own that turns each of these words into one of the same words, and no two into one. So
  * what others see in somebody's row was drawn without looking at what stands there: it is as likely after one real value as after any other;
  * how often each word occurs stays about the same, and the application gets only words it knows;
  * their owner's own table is read backwards for them, and forwards for what they type, so they see and change what is really there.

What stays true, for everybody to see: which words there are, about how often, and whether two rows of ONE person hold the same one.

An owner is told their real value only where a field of a JSON answer is called like the column. In a finished web page there is no such name, and the application itself may
go by the word (a state, a plan somebody pays for). Then honest people would see something wrong. So `--mix` tries each column first, and leaves out those where that happens.
"""

from __future__ import annotations

import json
import random
import re
import sqlite3
from collections import Counter

MOST_TABLES = 5000


def plain(name: str) -> str:
    """`created_ts` in the database is `createdTs` in the answer."""
    return name.replace("_", "").lower()


class Mixed:
    def __init__(self, conn: sqlite3.Connection, plan, owners: dict[str, dict], seed: int) -> None:
        """`owners`: table -> {rowid: whose}. `conn` holds the real data."""
        self._seed = seed
        often: dict[str, Counter] = {}
        #: (name of the field, whose) -> the value in their first row. What it becomes is drawn as often as each word occurs.
        self._first: dict[tuple[str, str], str] = {}
        #: The words as the database holds them: a number stays one.
        self._as: dict[str, dict[str, object]] = {}
        for t in plan.tables.values():
            for c in (c for c, kind in t.kinds.items() if kind == "mixed" and t.personal):
                rows = [(r, v) for r, v in conn.execute(f'SELECT rowid, "{c.replace(chr(34), chr(34) * 2)}" FROM "{t.name.replace(chr(34), chr(34) * 2)}" ORDER BY rowid')
                        if v not in (None, "") and not isinstance(v, bytes)]
                shared = Counter(str(v) for _, v in rows)
                often.setdefault(plain(c), Counter()).update({v: n for v, n in shared.items() if n > 1})
                for r, v in rows:
                    self._first.setdefault((plain(c), self.ref(owners.get(t.name, {}).get(r))), str(v))
                    self._as.setdefault(plain(c), {}).setdefault(str(v), v)
        self.words = {name: sorted(n) for name, n in often.items() if len(n) > 1}
        self._weights = {name: [often[name][w] for w in words] for name, words in self.words.items()}
        self._tables: dict[tuple[str, str], dict[str, str]] = {}

    @staticmethod
    def ref(person) -> str:
        """What the table of somebody in the database is drawn with."""
        return f"p{person}"

    def has(self, field: str, value: object) -> bool:
        return not isinstance(value, bool) and str(value) in self.words.get(plain(field), ())

    def table(self, field: str, whose: str) -> dict[str, str]:
        """Real word -> the one that stands for it in this person's rows."""
        key = plain(field), whose
        if key not in self._tables:
            rng, words = random.Random(f"{self._seed}:mixed:{key[0]}:{whose}"), self.words[key[0]]
            # drawn before anybody looks at what they really have, or it would tell something of it
            stands, rest = rng.choices(words, self._weights[key[0]])[0], rng.sample(words, len(words))
            out = dict(zip(words, rest, strict=True))
            if (first := self._first.get(key)) in out:
                back = {b: a for a, b in out.items()}
                out[back[stands]], out[first] = out[first], stands
            if len(self._tables) >= MOST_TABLES:
                self._tables.clear()
            self._tables[key] = out
        return self._tables[key]

    def stand_in(self, field: str, value, whose: str):
        """What the twin holds for it, in the type the database has it in."""
        return self._as[plain(field)][self.table(field, whose)[str(value)]]

    # -- for its owner --

    def put_back(self, text: str, people: dict[str, set[str]], stranger) -> str:
        """An answer of the twin with the real words in the visitor's own rows. `people`: whose tables they may read -> the invented values that stand for theirs. `stranger(texts)`: is one of these
        somebody else's? A row that names somebody else is left as it is: read with the wrong table it would show each visitor something different."""
        try:
            said = json.loads(text)
        except ValueError:
            return text
        if not isinstance(said, (dict, list)):
            return text
        backwards = {(name, ref): {b: a for a, b in self.table(name, ref).items()} for name in self.words for ref in people}
        old, new = [], []

        def whose(texts: set[str], before: str | None) -> str | None:
            found = next((ref for ref, theirs in people.items() if not theirs.isdisjoint(texts)), None)
            return found if found is not None else None if stranger(texts) else before

        def walk(x, ref: str | None, name: str = "") -> None:
            if isinstance(x, dict):
                here = whose(_texts(x), ref)
                for k, v in x.items():
                    walk(v, here, k)
            elif isinstance(x, list):
                for v in x:
                    walk(v, ref, name)
            elif x is not None and not isinstance(x, bool):
                old.append(x)
                real = backwards.get((plain(name), ref), {}).get(str(x))
                new.append(x if real is None else self._as[plain(name)][real] if isinstance(x, str) == isinstance(self._as[plain(name)][real], str) else type(x)(real))
        walk(said, next(iter(people), None))
        return text if old == new else _with(text, old, new)


def _texts(x: dict) -> set[str]:
    """The texts of one row: its own fields, and those of the single things in it (`"author": {...}`). A list in it is other rows."""
    out, todo = set(), [x]
    while todo:
        for v in todo.pop().values():
            if isinstance(v, dict):
                todo.append(v)
            elif isinstance(v, str):
                out.add(v)
    return out


_LEAF = re.compile(r'"(?:[^"\\]|\\.)*"(\s*:)?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?')


def _with(text: str, old: list, new: list) -> str:
    """`text` with its leaves changed, and everything else letter by letter as it was."""
    todo, out, at = iter(zip(old, new, strict=True)), [], 0
    for m in _LEAF.finditer(text):
        if m[1]:
            continue                    # the name of a field
        a, b = next(todo, (None, None))
        if a != json.loads(m[0]):
            return text                 # the same name twice in one object: json.loads has dropped one
        if a != b:
            out += text[at:m.start()], json.dumps(b, ensure_ascii=False)
            at = m.end()
    return "".join(out) + text[at:]
