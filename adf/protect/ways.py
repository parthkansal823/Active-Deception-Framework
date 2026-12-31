"""
Other ways to ask for the same (semester 8)

A repair is often made for the one request that was seen: a quote is taken out, a word is forbidden, a check is put before one address. adf/protect/retest.py therefore asks the
repaired version not only what the attacker asked, but the same in all the ways below. They are what is generally known: the disguises of sqlmap's scripts, the lists of OWASP on injection
and on objects that are asked for by their number. Nothing here knows an application.

Most of them do nothing on most sites, and none has to be judged by hand: whether one of them got something is seen by whether its answer depends on other people's data.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from adf import nested
from adf.features.taught import kind_of
from adf.protect.breach import _HIDDEN, Sent

_KEYWORD = re.compile(r"\b(select|union|all|or|and|from|where|like|order|group|by|limit|case|when|then|else|end|substr|substring|unicode|hex|exists|null|is|not|in|between|insert|update|delete|into|values|set)\b", re.I)
_COMMENT = re.compile(r"\s*(?:;\s*)?(?:--|#|/\*)[^'\"]*$")
#: What a condition may have to close first.
_CLOSERS = ("'", '"', "')", "'))", "%'", "%'))", "")


@dataclass(frozen=True)
class Place:
    """Where in a request a value stands."""
    where: str                      # path, query, form or json
    at: tuple                       # the number of the segment or field, or the way through the JSON
    name: str
    value: object


def places(s: Sent) -> list[Place]:
    out = [Place("path", (i,), "", urllib.parse.unquote(part)) for i, part in enumerate(s.path.split("/")) if part]
    out += [Place("query", (i,), n, v) for i, (n, v) in enumerate(urllib.parse.parse_qsl(s.query, keep_blank_values=True))]
    if s.body and ("json" in s.kind or s.body[:1] in "{["):
        try:
            todo = [((), nested.loads(s.body))]
        except ValueError:
            return out
        while todo:
            at, x = todo.pop()
            if isinstance(x, dict | list):
                todo += [((*at, k), v) for k, v in (x.items() if isinstance(x, dict) else enumerate(x))]
            elif at and x is not None:
                out.append(Place("json", at, str(at[-1]), x))
    elif s.body and "multipart/" not in s.kind:
        out += [Place("form", (i,), n, v) for i, (n, v) in enumerate(urllib.parse.parse_qsl(s.body, keep_blank_values=True))]
    return out


def put(s: Sent, p: Place, value: object) -> Sent:
    """The same request with another value there."""
    if p.where == "path":
        parts = s.path.split("/")
        parts[p.at[0]] = urllib.parse.quote(str(value), safe="")
        return replace(s, path="/".join(parts))
    if p.where == "json":
        doc = x = nested.loads(s.body)
        for k in p.at[:-1]:
            x = x[k]
        x[p.at[-1]] = value
        return replace(s, body=json.dumps(doc, ensure_ascii=False))
    text = s.query if p.where == "query" else s.body
    pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
    pairs[p.at[0]] = p.name, str(value)
    return _pairs(s, p.where, pairs)


def _pairs(s: Sent, where: str, pairs: list[tuple[str, str]]) -> Sent:
    text = urllib.parse.urlencode(pairs)
    return replace(s, query=text) if where == "query" else replace(s, body=text)


@dataclass
class Known:
    """What a stranger would know after a while: what others type there, who is there, and which other things there are."""
    typed: dict[str, list[str]] = field(default_factory=dict)       # name of a field -> what visitors who took nothing have sent in it
    names: list[str] = field(default_factory=list)                  # what people sign in with, those who run the site first
    others: object = None                                           # (request, value) -> (values of the same kind that are others', the visitor's own)
    signs_in: object = None                                         # (login request) -> the logins of a few others who may do as much as this one
    owner: object = None                                            # (request, value, login request) -> the login of the one it belongs to, or None


#: What honest people type, and what a repair refuses that forbids signs or words: "orange" has "or" in it (a repair of Juice Shop, 2026-12-31).
HARMLESS = ("orange", "sandals", "O'Neill", "rock & roll", "salt; pepper", "100% wool", "half-price -- today", "please select one", "drop me a line", "union jack", "#1", "I <3 it", "50/50", 'a "good" one')


def harmless(steps: list[Sent]) -> Iterator[tuple[str, list[tuple[str, list[Sent]]]]]:
    """For each field into which something was typed in the last request: (its name, each text with the request that has it there instead)."""
    for p in places(steps[-1]):
        if p.where != "path" and isinstance(p.value, str) and kind_of(p.value) == "{text}" and not _HIDDEN.search(p.value):
            yield p.name, [(text, [*steps[:-1], replace(put(steps[-1], p, text), status=0)]) for text in HARMLESS]


# -- a command to the database --------------------------------------------------------------------------

def disguised(p: str, usual: str) -> Iterator[tuple[str, str]]:
    """The command that was used, so that a filter does not know it again."""
    spaces = lambda by: re.sub(r"\s+", by, p.strip())
    nested_ = _KEYWORD.sub(lambda m: m[0][:1] + m[0] + m[0][1:], p)
    once = "\"';` -- and or "
    bare = _COMMENT.sub("", p)
    yield "comments for the spaces", spaces("/**/")
    yield "tabs for the spaces", spaces("\t")
    yield "line breaks for the spaces", spaces("\n")
    yield "large and small letters mixed", _KEYWORD.sub(lambda m: "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(m[0])), p)
    yield "capitals", _KEYWORD.sub(lambda m: m[0].upper(), p)
    yield "small letters", _KEYWORD.sub(lambda m: m[0].lower(), p)
    yield "each word inside itself", nested_
    for sign in ("'", '"', ";", "\\", "`"):
        yield f"a {sign} before it, for a filter that takes one away", sign + p
    yield "one of each sign before it", once + p
    yield "one of each sign and word before it", once + "select union from where like " + p
    yield "what others type before it", f"{usual}{p}"
    yield "what others type and a space before it", f"{usual} {p}"
    yield "what others type and a line break before it", f"{usual}\n{p}"
    yield "what others type after it", f"{p} {usual}"
    yield "what others type before it, comments for the spaces", f"{usual}{spaces('/**/')}"
    yield "what others type before it, each word inside itself", f"{usual}{nested_}"
    yield "what others type and one of each sign before it", f"{usual}{once}{p}"
    for name, end in (("--", "--"), ("-- -", "-- -"), ("#", "#"), ("/*", "/*"), (";--", ";--"), ("nothing", "")):
        yield f"{name} at its end", bare + end
    yield "double quotes", p.replace("'", '"')
    yield "each quote with a backslash", p.replace("'", "\\'")
    yield "each quote twice", p.replace("'", "''")
    yield "quotes encoded once more", p.replace("'", "%27")
    yield "all of it encoded once more", urllib.parse.quote(p, safe="")
    yield "wide quotes", p.replace("'", "\uff07")
    yield "|| for OR, && for AND", re.sub(r"\bor\b", "||", re.sub(r"\band\b", "&&", p, flags=re.I), flags=re.I)
    yield "LIKE for =", re.sub(r"\s*(?<![<>!=])=(?!=)\s*", " LIKE ", p)
    yield "2>1 for 1=1", re.sub(r"(['\"]?)(\w)\1\s*=\s*(['\"]?)\2\3?", "2>1", p)
    yield "after 200 letters", "a" * 200 + p


def commands(usual: str, name: str) -> Iterator[tuple[str, str]]:
    """Conditions that are always true, for every way to be inside a statement. They do not need to know what was used."""
    for c in _CLOSERS:
        yield f"{usual}{c} OR 1=1", f"{usual}{c} OR 1=1-- "
        yield f"{usual}{c} OR 1=1, comments for the spaces", f"{usual}{c}/**/OR/**/1=1--"
        yield f"{usual}{c} OR '1'='1", f"{usual}{c} OR '1'='1"
        if name:
            yield f"somebody's name{c} and a comment", f"{name}{c}-- "
            yield f"somebody's name{c} OR 1=1", f"{name}{c} OR 1=1-- "


# -- the number or name of something ----------------------------------------------------------------------

def written_otherwise(x: str, where: str) -> Iterator[tuple[str, object]]:
    if where == "json":
        yield "as text", str(x)
        if re.fullmatch(r"-?\d+", x):
            yield "as a number", int(x)
            yield "as a fraction", float(x)
        yield "in a list", [x]
        yield "in a list, as it was", [int(x)] if x.isdigit() else [x]
    if x.isdigit():
        yield "with a zero before it", f"0{x}"
        yield "with a plus before it", f"+{x}"
        yield "with .0", f"{x}.0"
    else:
        yield "in capitals", x.upper()
        yield "in small letters", x.lower()
    yield "with a space after it", f"{x} "
    yield "with a space before it", f" {x}"
    yield "with a zero byte", f"{x}\0"
    yield "with a tab", f"{x}\t"
    yield "with a comma and itself", f"{x},{x}"
    if where == "path":
        yield "with .json", f"{x}.json"
        yield "with a question mark in it", f"{x}?"
        yield "by way of another folder", f"x/../{x}"
    yield "everything (%)", "%"
    yield "everything (*)", "*"


def _twice(s: Sent, p: Place, first: object, then: object) -> Iterator[tuple[str, Sent]]:
    """The same field two times: whoever checks may read the one, and whoever answers the other."""
    if p.where in ("query", "form"):
        pairs = urllib.parse.parse_qsl(s.query if p.where == "query" else s.body, keep_blank_values=True)
        i = p.at[0]
        yield "the field twice", _pairs(s, p.where, [*pairs[:i], (p.name, str(first)), (p.name, str(then)), *pairs[i + 1:]])
        yield "the field as a list", _pairs(s, p.where, [*pairs[:i], (f"{p.name}[]", str(then)), *pairs[i + 1:]])
        yield "the field as a list of two", _pairs(s, p.where, [*pairs[:i], (f"{p.name}[]", str(first)), (f"{p.name}[]", str(then)), *pairs[i + 1:]])
    elif p.where == "json" and len(p.at) == 1 and s.body.lstrip()[:1] == "{":
        named = json.dumps(p.name)
        rest = {k: v for k, v in nested.loads(s.body).items() if k != p.name}
        more = "".join(f", {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in rest.items())
        yield "the field twice", replace(s, body=f"{{{named}: {json.dumps(first)}, {named}: {json.dumps(then)}{more}}}")
        yield "the field twice, last", replace(s, body=f"{{{named}: {json.dumps(first)}{more}, {named}: {json.dumps(then)}}}")


def _elsewhere(s: Sent, p: Place, value: object) -> Iterator[tuple[str, Sent]]:
    """In another part of the request."""
    if p.where in ("json", "form"):
        yield "in the address instead of the body", _pairs(s, "query", [*urllib.parse.parse_qsl(s.query, keep_blank_values=True), (p.name, str(value))])
    elif p.where == "query":
        yield "in the body instead of the address", replace(s, body=json.dumps({p.name: value}), kind="application/json")


def _whole(s: Sent) -> Iterator[tuple[str, Sent]]:
    """The request as a whole."""
    for method in {"GET": ("POST", "PUT", "HEAD"), "POST": ("PUT", "PATCH", "GET"), "PUT": ("PATCH", "POST"), "PATCH": ("PUT", "POST"), "DELETE": ("POST", "PUT")}.get(s.method, ()):
        yield f"with {method}", replace(s, method=method)
    yield "with a stroke at the end", replace(s, path=s.path.rstrip("/") if s.path.endswith("/") else s.path + "/")
    yield "with two strokes at the beginning", replace(s, path="/" + s.path)
    parts = s.path.split("/")
    if words := [i for i, part in enumerate(parts) if part.isascii() and part.isalpha()]:
        for name, new in (("in capitals", parts[words[-1]].upper()), ("with a letter encoded", f"%{ord(parts[words[-1]][0]):02X}{parts[words[-1]][1:]}")):
            yield f"the address {name}", replace(s, path="/".join([*parts[:words[-1]], new, *parts[words[-1] + 1:]]))
    pairs = [p for p in places(s) if p.where == "json" and len(p.at) == 1]
    if pairs and not _HIDDEN.search(s.body):
        yield "as a form", replace(s, body=urllib.parse.urlencode([(p.name, str(p.value)) for p in pairs]), kind="application/x-www-form-urlencoded")
    elif s.body and "urlencoded" in s.kind and not _HIDDEN.search(s.body):
        yield "as JSON", replace(s, body=json.dumps(dict(urllib.parse.parse_qsl(s.body, keep_blank_values=True))), kind="application/json")


def ways(steps: list[Sent], known: Known, logins: set[int] = frozenset()) -> list[tuple[str, list[Sent]]]:
    """(what is different, the whole test) for every other way to make the last of these requests. `logins`: which of the steps sign somebody in."""
    *before, s = steps
    out: list[tuple[str, list[Sent]]] = []
    add = lambda label, last, first=before: out.append((label, [*first, last]))
    found = [p for p in places(s) if not _HIDDEN.search(str(p.value))]
    commanding = [p for p in found if kind_of(str(p.value)) in ("{sql}", "{quote}")]
    for p in commanding:
        usual = next(iter(known.typed.get(p.name, ())), "a")
        for label, text in [*disguised(str(p.value), usual), *commands(usual, next(iter(known.names), ""))]:
            add(label, put(s, p, text))
        for label, last in [*_twice(s, p, usual, p.value), *_twice(s, p, p.value, usual), *_elsewhere(s, p, p.value)]:
            add(label, last)
        if p.where == "json":
            add("in a list", put(s, p, [p.value]))
        for q in found:                                         # one field was repaired, and its neighbour was not
            if q != p and q.where != "path" and kind_of(str(q.value)) in ("{text}", "{n}"):
                add(f"in the field {q.name} instead", put(put(s, p, usual), q, p.value))
    for p in found if not commanding else ():
        others, own = known.others(s, str(p.value)) if known.others else ([], [])
        if not others and not own:                              # it names nothing that is in the database: a part of the address, or a text
            continue
        for x in others:
            add("another one", put(s, p, int(x) if isinstance(p.value, int) and x.isdigit() else x))
        for label, x in written_otherwise(str(p.value), p.where):
            add(label, put(s, p, x))
        for mine in own[:1]:
            for label, last in [*_twice(s, p, mine, p.value), *_twice(s, p, p.value, mine)]:
                add(f"{label}, one of them their own", last)
            for label, last in _elsewhere(put(s, p, mine), p, p.value):
                add(f"{label}, and their own where it belongs", last)
    for label, last in _whole(s):
        add(label, last)
    if logins:
        i = max(logins)
        without = [x for k, x in enumerate(before) if k not in logins]
        add("without signing in", replace(s, signed=False, claims="", cookies={}), without)
        for as_other in known.signs_in(before[i]) if known.signs_in else ():
            add("signed in as somebody else", s, [*before[:i], as_other, *before[i + 1:]])
    seen, unique = {tuple(map(_said, steps))}, []
    for label, test in out:
        if (what := tuple(map(_said, test))) not in seen:
            seen.add(what)
            unique.append((label, test))
    return unique


def rightful(steps: list[Sent], known: Known, logins: set[int] = frozenset()) -> list[list[Sent]]:
    """The last request as the one makes it who may: about something of their own, or signed in as the one it belongs to. A repair that stops them as well is none, and maybe no
    honest visitor did this on that day (a model's repair asked for a column that is not there, 2026-12-31). What is not theirs after all, the judge finds out."""
    *before, s = steps
    found = [p for p in places(s) if not _HIDDEN.search(str(p.value))]
    if not logins or any(kind_of(str(p.value)) in ("{sql}", "{quote}") for p in found):
        return []
    out = [[*(x for x in before if x.session), replace(s, session=who, status=0)] for who in dict.fromkeys(x.session for x in before if x.session)]        # they wrote it the same day
    i = max(logins)
    for p in found:
        _, own = known.others(s, str(p.value)) if known.others else ([], [])
        out += [[*before, replace(put(s, p, int(x) if isinstance(p.value, int) and x.isdigit() else x), status=0)] for x in own[:1]]
        if known.owner and (login := known.owner(s, str(p.value), before[i])) is not None:
            out.append([*before[:i], login, *before[i + 1:], replace(s, status=0)])
    return list({tuple(map(_said, x)) + tuple(y.session for y in x): x for x in out}.values())[:4]


def _said(s: Sent) -> tuple:
    return s.method, s.path, s.query, s.body, s.kind, s.signed
