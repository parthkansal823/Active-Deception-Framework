"""
What a detector can learn from the judge about one site (semester 8, `application.taught`).

The judge (adf/protect/judge.py) says afterwards which request obtained private data of somebody else. No person labels anything, and it needs no idea of what an attack
looks like. adf/protect/teach.py turns such a day into two things a request can be asked about before it is answered:

  harm      1 if a request of this form has given somebody data of others, and nobody who was cleared has made one. Else 0
  targets   how many different objects this session has asked for at addresses that have shown data of others, less one

The form of a request is its method, its address with names and numbers left out, and for each field what kind of value it had. So a request nobody has made before can have a
form that is known. The two are added to what the second detector already counts, with weights that are at least 0. Hence whoever the second detector catches is
still caught, at the same request or an earlier one: teaching cannot make it blinder, whatever stood in the log.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field

from adf import nested
from adf.features.second import SecondExtractor
from adf.meter.sql_shape import breaks, injects
from adf.schema import Record

ANY = "*"
#: They are always 0 for the second detector, so its meter has two places left.
HARM, TARGETS = "mal_input_length", "mal_special_char_ratio"
_NUMBER = re.compile(r"-?\d+")
_KEY = re.compile(r"[0-9a-fA-F]{12,}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|(?=[\w-]*\d)[\w-]{16,}")
_WORD = re.compile(r"[A-Za-z_][A-Za-z_-]{0,19}")
_SECRET = re.compile(r"pass|pwd|secret|token|otp|pin\b", re.I)


def kind_of(value: str) -> str:
    if _NUMBER.fullmatch(value):
        return "{n}"
    if injects(value):
        return "{sql}"
    if breaks(value):
        return "{quote}"
    return "{key}" if _KEY.fullmatch(value) else "{text}"


def fields_of(query: str, body: str, content_type: str) -> list[tuple[str, str]]:
    """Every value the visitor sent, with the name it was sent under."""
    out = urllib.parse.parse_qsl(query, keep_blank_values=True)
    if body and ("json" in content_type or body[:1] in "{["):
        try:
            out += _leaves(nested.loads(body))
        except ValueError:
            out.append(("", body))
    elif body and "multipart/" not in content_type:
        out += urllib.parse.parse_qsl(body, keep_blank_values=True) or [("", body)]
    return out


def _leaves(x, at: str = "") -> Iterator[tuple[str, str]]:
    todo = [(at, x)]
    while todo:
        at, x = todo.pop()
        if isinstance(x, dict):
            todo += [(f"{at}.{k}", v) for k, v in x.items()]
        elif isinstance(x, list):
            todo += [(f"{at}[]", v) for v in x]
        elif x is not None:
            yield at, str(x).lower() if isinstance(x, bool) else str(x)


@dataclass
class Look:
    """One request, as the taught detector sees it."""
    route: str
    form: str
    target: str


@dataclass
class Taught:
    """What was learnt about a site. Kept in the file of its meter, under "site"."""
    #: Addresses seen, by segment; ANY stands for names and numbers.
    tree: dict = field(default_factory=dict)
    #: "route field" -> the few words it takes, such as PRIVATE or PUBLIC
    words: dict[str, list[str]] = field(default_factory=dict)
    harm: dict[str, int] = field(default_factory=dict)              # form -> how many sessions got data of others by it
    personal: list[str] = field(default_factory=list)               # routes that have shown data of others

    def __post_init__(self) -> None:
        self._personal = set(self.personal)

    def look(self, method: str, path: str, query: str, body: str = "", content_type: str = "") -> Look:
        node, route, target, kinds = self.tree, [], [], []
        for part in filter(None, path.split("/")):
            part = urllib.parse.unquote(part)
            if part in node and part != ANY:
                route.append(part)
                node = node[part]
                continue
            route.append(ANY)
            target.append(part)
            kinds.append(kind_of(part))
            node = node.get(ANY, {})
        where, sent = f"{method} /{'/'.join(route)}", []
        for name, value in fields_of(query, body, content_type):
            if _SECRET.search(name):
                sent.append(f"{name}=")
            elif value in self.words.get(f"{where} {name}", ()):
                sent.append(f"{name}={value}")
            else:
                sent.append(f"{name}={kind_of(value)}")
                target.append(value)
        return Look(where, f"{where} {' '.join(kinds)}?{'&'.join(sorted(set(sent)))}", "\x1f".join(target))

    def evidence(self, look: Look) -> tuple[float, str]:
        """(how harmful this form of request has been, the object it asks for if such objects have shown data of others)"""
        return float(look.form in self.harm), look.target if look.route in self._personal else ""

    def of(self, record: Record) -> tuple[float, str]:
        ask = record.request
        return self.evidence(self.look(ask.method, ask.path, ask.query or "", ask.body or "", ask.content_type or ""))

    def as_dict(self) -> dict:
        return {"tree": self.tree, "words": self.words, "harm": self.harm, "personal": self.personal}

    @classmethod
    def load(cls, path) -> Taught:
        with open(path, encoding="utf-8") as f:
            return cls(**json.load(f)["site"])


class Memory:
    """What the two numbers are for one session so far. Small, because the proxy copies it for every answer it thinks through."""

    def __init__(self) -> None:
        self.harm, self.targets = 0.0, frozenset()

    def add(self, evidence: tuple[float, str]) -> dict[str, float]:
        harm, target = evidence
        self.harm = max(self.harm, harm)
        if target and len(self.targets) < 100:
            self.targets |= {target}
        return {HARM: self.harm, TARGETS: float(max(len(self.targets) - 1, 0))}


class TaughtExtractor(SecondExtractor):
    """The second detector's features and these two. The dialect has looked at the request before it restated it for the meter (`Dialect.for_meter`)."""

    def __init__(self, dead_links: bool = False, every_field: bool = False, answered_numbers: bool = False, sql_anywhere: bool = False, same_address: bool = False,
                 same_tail: bool = False) -> None:
        super().__init__(dead_links, every_field, answered_numbers, sql_anywhere, same_address, same_tail)
        self._memory = Memory()

    def observe(self, record: Record) -> dict[str, float]:
        return super().observe(record) | self._memory.add(getattr(record, "evidence", (0.0, "")))
