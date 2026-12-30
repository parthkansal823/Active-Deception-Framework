"""
O'Brien is a name (semester 8).

A search for a name with an apostrophe breaks a search box that pastes it into its SQL. The application answers with an error, and the frozen meter
takes one error on a visitor's first search for probing: every honest O'Brien was moved to the decoy (docs/SEM8_PLAN.md, reported run of 2026-12-30).
The meter is right about errors and is told the wrong thing, so such a request is restated before it is scored: without the apostrophe, and without the error it caused.

What may be restated must be something nobody can read data with. A value qualifies if it is words of letters with ONE apostrophe between two letters, no word
beside the apostrophe is a word of SQL, and every other value of the request is plain as well: O'Brien beside `id=1 or 1` must not excuse the error that the other one caused. Pasted between single quotes it leaves an odd number of them, which no
database accepts; pasted in twice, some text of the query is followed by a word that is no operator, which none accepts either. tests/test_names.py tries both by force.
An attacker who begins with O'Brien learns that the box breaks, and is seen at the next request.
"""

from __future__ import annotations

import re

_WORD = r"[^\W\d_]+(?:-[^\W\d_]+)*"
_NAME = re.compile(rf"({_WORD}(?: {_WORD}){{0,4}})['\u2019]({_WORD}(?: {_WORD}){{0,4}})")
_QUOTES = re.compile("['\"`\\\\\u2019]")
_PLAIN = re.compile(r"[\w\s.,@:+/-]*")
#: Beside the apostrophe these could go on with the statement, in SQLite, MySQL, PostgreSQL or SQL Server.
_SQL = frozenset("""all alter and any as asc begin between binary by call case cast collate commit contains create cross declare default delete desc describe distinct div do drop else end escape
    except exec execute exists explain for from full glob go group having if ilike in inner insert intersect into is isnull join left like limit match minus mod natural not notnull null offset on or
    order outer over overlaps pragma procedure regexp replace returning right rlike rollback select set similar some sounds table then to truncate union update using values vacuum waitfor when where window with
    xor""".split())


def is_name(value: str) -> bool:
    found = _NAME.fullmatch(value.strip())
    if not found or len(value) > 80:
        return False
    before, after = found[1].lower().split(), found[2].lower().split()
    # d'or, Kid's: a word of SQL that is the last one has nothing to go on with
    return before[-1] not in _SQL and (after[0] not in _SQL or len(after) == 1)


def plain(values: list[str]) -> dict[str, str]:
    """The one value of a request that is a name with an apostrophe -> the same without it. Empty if another could have done anything."""
    quoted = {v for v in values if _QUOTES.search(v)}
    if len(quoted) != 1 or not is_name(value := quoted.pop()):
        return {}
    if any(not _PLAIN.fullmatch(v) or "--" in v or "/*" in v or not _SQL.isdisjoint(v.lower().split()) for v in values if v != value):
        return {}
    return {value: value.replace("'", "").replace("\u2019", "")}
