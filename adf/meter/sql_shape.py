"""
Is this input SQL that has broken out of its quotes? A parser is asked, not a list of words (semester 8).

An injection works because what somebody typed does not stay a value: it closes the quote it was pasted into, and what comes behind it is read as part of the
statement. So the input is pasted into a few typical places of a statement, and SQLite says whether the result is a statement. O'Brien closes the quote and leaves
nonsense. "Please select one of the dates from the list" never leaves it. `x' OR '1'='1` leaves it and still is SQL, and no amount of filler changes that.

Nothing is run. Every statement begins with EXPLAIN, the database is empty and in memory, and it is told to refuse everything. Words of other databases are put into words
SQLite knows first (`_plain_sql`), since only the shape matters: MySQL's # comments, WAITFOR DELAY, TOP 5.

The idea of comparing the statement with and without the input is Su and Wassermann's ("The essence of command injection attacks", POPL 2006), who do it inside
the application. A proxy does not see the statement, hence the typical places.
"""

from __future__ import annotations

import functools
import re
import sqlite3
import threading
import urllib.parse

#: Longer than this SQLite is not asked at once: letters that say nothing are shortened first.
_LONG = 4000
_HAS_QUOTE = re.compile(r"['\"\u2019`]")
_NUMBER_FIRST = re.compile(r"\s*[-+(]*\s*(?:\d|@|null\b|true\b|false\b)|\s*\)|\s*\(+\s*(?:select\b|')", re.I)
#: "12 and 13" and `"MOD" and "ROCK"` are English, and valid SQL that does nothing. It must do something: compare, call, choose, cut off the rest, go on with another statement.
_DOES = re.compile(r"[=<>;]|\|\||--|/\*|\b[a-z_]\w*\s*\(|\b(?:select|union|having|case|between|like|glob|is|in|exists)\b.*[\w'\")]|\border\s+by\s+\d|\b(?:or|and)\b[\s(]*(?:not\b|[-+~!])*[\s(]*(?:'0'|\d)", re.I | re.S)
#: Without a quote, "1950 or 1960" and "50% off -- today only" are SQL too, and mean nothing by it. `1 or 1` is what an attacker types.
_SMALL_TALK = re.compile(r"\s*(\d+)\s+(?:or|and)\s+(?!\1\s*$)(?!0*1\s*$)\d+\s*", re.I)
_REMARK = re.compile(r"--[^\n]*\Z")
_QUOTED = re.compile(r"'((?:[^']|'')*)(?:'|$)|\"((?:[^\"]|\"\")*)(?:\"|$)", re.S)
_VERB = re.compile(r"\s*\(*(?:select|insert|update|delete|drop|create|alter|exec|execute|declare|waitfor|shutdown|begin|if|set|truncate|call|merge|grant|revoke|attach|pragma|with|copy|do|use|replace|load|vacuum)\b|\s*(?:--|/\*)", re.I)
_SYNTAX = ("syntax error", "unrecognized token", "incomplete input")
_WORDS = [(re.compile(a, re.I | re.S), b) for a, b in (
    (r"/\*!\d*(.*?)\*/", r" \1 "),                                  # MySQL runs what stands in such a comment
    (r"/\*(?!.*\*/).*\Z", "-- "), (r"\s+using\s+\w+\s*(?=\))", ""), (r"\s+in\s+boolean\s+mode\b", ""), (r"\^", "|"), (r"(?<=[\s)'\"])(?:!\s*)+(?=['\"])", " not "),
    (r"\bwaitfor\s+(?:delay|time)\s+", "select "), (r"\bselect\s+top\s*\(?\d+\)?", "select "), (r"\bselect\s+(?:distinctrow|sql_\w+)\b", "select "),
    (r"\binto\s+(?:out|dump)file\b", "||"), (r"\bprocedure\s+analyse\b", "|| analyse"),
    (r"&&", " and "), (r"\|\|", " || "), (r"\b(?:rlike|regexp|sounds\s+like|similar\s+to|ilike)\b(?:\s+binary\b)?", "like"), (r"(?<=[\s)])(?:xor|div|mod)(?=[\s(])", "or"),
    (r"\bif\s*(?=\()", "iif"), (r"<=>|!<|!>", "="), (r"@@", "@"), (r"::\s*\w+", ""), (r"\bbinary\s+", ""), (r"\b(?:any|some|all)\s*\(\s*select\b", "(select"),
    (r"\bfrom\s+(-?\d+)\s+for\s+(-?\d+)", r", \1, \2"), (r"\bfrom\s+(-?\d+)\s*\)", r", \1)"), (r"\blimit\s+(\d+)\s*,\s*(\d+)", r"limit \1"),
    (r"!\s*(?=[\d(])", " not "), (r"~\s*(?=[(\w])", "~"))]

#: Seen on a real server (tools/real_log_eval.py) and not understood until then, looked for with `wide`: a function of a package (DBMS_PIPE.RECEIVE_MESSAGE), XOR next to a quote,
#: a second statement without a semicolon, which SQL Server takes, and a value that is nothing but a call. The calls are named, since "call(me)" is English as well as SQL.
_WIDE = [(re.compile(a, re.I), b) for a, b in ((r"\b[a-z_]\w*\.([a-z_]\w*)\s*(?=\()", r"\1"), (r"(?<=[\s)'\"])xor(?=[\s('\"])", " or "), (r"(?<=[\w)'\"])\s+(?=waitfor\s+(?:delay|time)\b)", "; "))]
_CALL_FIRST = re.compile(r"\s*(?:if|sleep|benchmark|pg_sleep|updatexml|extractvalue)\s*\(", re.I)

_mine = threading.local()


def _refuse(*_) -> int:
    return sqlite3.SQLITE_DENY


def _is_sql(statement: str) -> bool:
    """Up to the first `;`. A table that is not there is no mistake in the shape."""
    conn = getattr(_mine, "conn", None)
    if conn is None:
        conn = _mine.conn = sqlite3.connect(":memory:")
        conn.set_authorizer(_refuse)
    try:
        conn.execute("EXPLAIN " + statement)
    except (sqlite3.Error, sqlite3.Warning) as e:
        return not any(s in str(e) for s in _SYNTAX)
    except (ValueError, UnicodeError):              # a zero byte, half a character
        return False
    return True


def _bare(text: str) -> str:
    """Every text in it as '' or, if it begins with a digit and so may count as true, as '0'."""
    return _QUOTED.sub(lambda m: "'0'" if (m[1] or m[2] or "").strip()[:1].isdigit() else "''", text)


def _hash_comments(text: str) -> str:
    """MySQL: from # to the end of the line. Not inside quotes."""
    if "#" not in text:
        return text
    return re.sub(r"('(?:[^']|'')*'|\"(?:[^\"]|\"\")*\")|#", lambda m: m[1] or "-- ", text)


def _plain_sql(text: str) -> str:
    for pattern, instead in _WORDS:
        text = pattern.sub(instead, text)
    return _hash_comments(text)


def _shorter(text: str) -> str:
    """A comment and a word say the same when they are short."""
    text = re.sub(r"/\*(?!!).*?\*/", "/**/", text, flags=re.S)
    return re.sub(r"(\w{40})\w+", r"\1", re.sub(r"\s{3,}", "  ", text))


def _leaves(value: str, quote: str) -> int:
    """Where the quote is closed that the value is pasted behind, or -1: O''Brien does not close it."""
    at = 0
    while (at := value.find(quote, at)) >= 0:
        if value[at + 1:at + 2] != quote:
            return at
        at += 2
    return -1


def _statements(value: str, wide: bool = False):
    """The value in the places it may have been meant for."""
    deep = min(value.count(")"), 3)
    for quote in ("'", '"'):
        at = _leaves(value, quote)
        # a doubled quote closes nothing if the value begins behind one, but '' at its very start may be an empty value and an end
        if at < 0 and not value.startswith(quote):
            continue
        for k in range(deep, -1, -1):
            for before, after in ((quote, quote), (quote + "%", "%" + quote)):
                yield value[max(at, 0) + 1:] + quote, f"SELECT a FROM t WHERE {'(' * k}a = {before}{value}{after}{')' * k}"
    if (_NUMBER_FIRST.match(value) or wide and _CALL_FIRST.match(value)) and not _SMALL_TALK.fullmatch(said := _REMARK.sub("", value)):
        for k in range(deep, -1, -1):
            yield said, f"SELECT a FROM t WHERE {'(' * k}a = {value}{')' * k}"
        yield said, f"SELECT a FROM t ORDER BY {value}"


def breaks(value: str) -> bool:
    """Does it leave its quotes, SQL or not? Then an error may be its doing, and trying that out is how an injection is looked for."""
    return any(_leaves(text, quote) >= 0 for text in (value, urllib.parse.unquote(value)) for quote in ("'", '"')) or value.endswith("\\")


@functools.lru_cache(4096)
def injects(value: str, wide: bool = False) -> bool:
    """Does it leave the place it was typed into, and is what comes out still SQL?"""
    if len(value) < 3 or not (_HAS_QUOTE.search(value) or _DOES.search(value) or "%" in value):
        return False
    if len(value) > _LONG and len(value := _shorter(value)) > 25 * _LONG:
        value = value[:25 * _LONG]
    texts = [value, _plain_sql(value)]
    if wide:
        plainer = value
        for pattern, instead in _WIDE:
            plainer = pattern.sub(instead, plainer)
        texts.append(_plain_sql(plainer))
    for text in dict.fromkeys(texts):
        for rest, statement in _statements(text, wide):
            first, more, second = _bare(rest).partition(";")
            if (_VERB.match(second) if more else _DOES.search(first)) and _is_sql(statement):
                return True
    return "%" in value and (again := urllib.parse.unquote(value)) != value and injects(again, wide)
