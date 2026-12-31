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
#: And this is as much as it takes at all.
_LONGEST = 900_000
_HAS_QUOTE = re.compile(r"['\"\u2019`]")
_NUMBER_FIRST = re.compile(r"\s*[-+(]*\s*(?:\d|@|null\b|true\b|false\b)|\s*\)|\s*\(+\s*(?:select\b|')", re.I)
#: "12 and 13" and `"MOD" and "ROCK"` are English, and valid SQL that does nothing. It must do something: compare, call, choose, cut off the rest, go on with another statement.
_DOES = re.compile(r"[=<>;]|\|\||--|/\*|\b[a-z_]\w*\s*\(|\b(?:select|union|having|case|between|like|glob|is|in|exists)\b.*[\w'\")]|\border\s+by\s+\d|\b(?:or|and)\b[\s(]*(?:not\b|[-+~!])*[\s(]*(?:'0'|\d)", re.I | re.S)
#: Without a quote, "1950 or 1960" and "50% off -- today only" are SQL too, and mean nothing by it. `1 or 1` is what an attacker types.
_SMALL_TALK = re.compile(r"\s*(\d+)\s+(?:or|and)\s+(?!\1\s*$)(?!0*1\s*$)\d+\s*", re.I)
_RUN = re.compile(r"/\*!\d*(.*?)\*/", re.S)
_TEXT = re.compile(r"'[^']*'|\"[^\"]*\"|(?:--|#)[^\n]*")
_SPACES = re.compile(r"\s{3,}")
#: %u0027, as IIS reads it, and \u0027 in JSON that nobody could read as such.
_UNICODE = re.compile(r"[%\\]u([0-9a-f]{4})", re.I)
_PERCENTS = re.compile(r"%(?:25)+")
_QUOTED = re.compile(r"'((?:[^']|'')*)(?:'|$)|\"((?:[^\"]|\"\")*)(?:\"|$)", re.S)
_VERB = re.compile(r"\s*\(*(?:select|insert|update|delete|drop|create|alter|exec|execute|declare|waitfor|shutdown|begin|if|set|truncate|call|merge|grant|revoke|attach|pragma|with|copy|do|use|replace|load|vacuum)\b|\s*(?:--|/\*)", re.I)
_SYNTAX = ("syntax error", "unrecognized token", "incomplete input")
_WORDS = [(re.compile(a, re.I | re.S), b) for a, b in (
    (r"\s+using\s+\w+\s*(?=\))", ""), (r"\s+in\s+boolean\s+mode\b", ""), (r"\^", "|"), (r"(?<=[\s)'\"])(?:!\s*)+(?=['\"])", " not "),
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

#: With `anywhere`: places where a name stands and no value, as in `sort=name AND (SELECT ...)` or `table=pay WHERE 1=1 UNION SELECT ...`. English fits there as well: "red and blue" are two columns, and
#: "trade union select committee" is a whole statement. So something must be in it that nobody writes by chance: a SELECT, in parentheses or behind UNION, that takes a number, a text or a call, or
#: one of the calls that are made for what they do and not for what they say. Made from what a public site in Indonesia had got (docs/SEM8_PLAN.md, goal T2).
_ACTS = re.compile(r"\bunion\s+(?:all\s+|distinct\s+)?\(?\s*select\s*(?:[-\d'\"(*@]|null\b|[\w.]+\()|\(\s*select\s*(?:[-\d'\"(*@]|null\b|[\w.]+\(|case\b|[\w.]+\s+from\s+\w)"
                   r"|(?<![.\w])(?:sleep|pg_sleep|updatexml|extractvalue|randomblob)\(|\bload_file\(\s*['\"0c]|\bbenchmark\([^()]*,|\bdbms_\w+\.\w+\("
                   r"|\b(?:and|or)\s+[(\s]*-?\d+[)\s]*(?:=|<>|!=|\blike\b)[(\s]*-?\d|(?<![.\w])(?:version|database|schema|current_user|session_user|system_user)\(\s*\)", re.I)
#: And a second statement without a semicolon, which SQL Server takes as well. In 2008 and 2012 such requests were sent to every site in reach: `21 update Content set Title=cast(...`.
_NEXT = re.compile(r"(?:(?<=['\")])\s*|(?<=\w)\s+)(?=declare\s+@|exec(?:ute)?\s*\(?\s*(?:@|master\b|xp_|sp_)|update\s+[\w.\[\]]+\s+set\s+[\w.\[\]]+\s*=|insert\s+into\s+[\w.]+\s*(?:\([^()]*\)\s*)?(?:values\b|select\b)"
                   r"|delete\s+from\s+[\w.]+\s*(?:where\s+\w+\s*[=<>]|;|--)|drop\s+(?:table|database)\s+[\w.]+\s*(?:;|--|/\*|['\"]))", re.I)
_INSIDE = re.compile(r"\[([^\[\]]{4,})\]")

_mine = threading.local()


def _refuse(*_) -> int:
    return sqlite3.SQLITE_DENY


def _is_sql(statement: str) -> bool:
    """Up to the first `;`. A table that is not there is no mistake in the shape."""
    if len(statement) > _LONGEST:
        return False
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


@functools.lru_cache(8)
def _bare(text: str) -> str:
    """Every text in it as '' or, if it begins with a digit and so may count as true, as '0'."""
    return _QUOTED.sub(lambda m: "'0'" if (m[1] or m[2] or "").strip()[:1].isdigit() else "''", text)


def _hash_comments(text: str) -> str:
    """MySQL: from # to the end of the line. Not inside quotes."""
    if "#" not in text:
        return text
    return re.sub(r"('(?:[^']|'')*'|\"(?:[^\"]|\"\")*\")|#", lambda m: m[1] or "-- ", text)


def _said(text: str) -> str:
    """Without the comment that its last line ends with."""
    at = text.find("--", text.rfind("\n") + 1)
    return text if at < 0 else text[:at]


def _closed(text: str) -> tuple[str, str]:
    """Up to the end of the last comment, and what comes behind it. A search for the end of each comment in the second part would read all of it again for every one that is opened there."""
    end = text.rfind("*/") + 2
    return (text[:end], text[end:]) if end > 1 else ("", text)


def _plain_sql(text: str) -> str:
    closed, rest = _closed(text)
    if (run := _RUN.sub(r" \1 ", closed)) != closed:        # MySQL runs what stands in such a comment
        text = _SPACES.sub("  ", run + rest) if len(text) > _LONG else run + rest
    if (opened := text.find("/*", max(text.rfind("*/") - 1, 0))) >= 0:
        text = text[:opened] + "-- "
    for pattern, instead in _WORDS:
        text = pattern.sub(instead, text)
    return _hash_comments(text)


def _shorter(text: str) -> str:
    """A comment and a word say the same when they are short."""
    closed, rest = _closed(text)
    text = re.sub(r"/\*(?!!).*?\*/", "/**/", closed, flags=re.S) + rest
    return re.sub(r"(\w{40})\w+", r"\1", re.sub(r"\s{3,}", "  ", text))


def _short_texts(text: str) -> str:
    """What stands in quotes, or behind the last word of a line that counts."""
    return _TEXT.sub(lambda m: m[0] if len(m[0]) < 60 else m[0][:20] + (m[0][0] if m[0][0] in "'\"" else ""), text)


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
    whole = value
    for quote in ("'", '"'):
        at = _leaves(whole, quote)
        # a doubled quote closes nothing if the value begins behind one, but '' at its very start may be an empty value and an end
        if at < 0 and not whole.startswith(quote):
            continue
        value = whole
        if len(value) > _LONG:                      # what stands before the end of the quote is a text, and so is what stands between two others
            value = value[:max(at, 0)][:20] + quote + _short_texts(value[max(at, 0) + 1:])
            at = min(max(at, 0), 20)
        for k in range(deep, -1, -1):
            for before, after in ((quote, quote), (quote + "%", "%" + quote)):
                yield value[max(at, 0) + 1:] + quote, f"SELECT a FROM t WHERE {'(' * k}a = {before}{value}{after}{')' * k}"
    value = whole if len(whole) <= _LONG else _short_texts(whole)
    if (_NUMBER_FIRST.match(value) or wide and _CALL_FIRST.match(value)) and not _SMALL_TALK.fullmatch(said := _said(value)):
        for k in range(deep, -1, -1):
            yield said, f"SELECT a FROM t WHERE {'(' * k}a = {value}{')' * k}"
        yield said, f"SELECT a FROM t ORDER BY {value}"


def _without_remarks(text: str) -> str:
    """In one pass, however many are opened. What MySQL runs of them stays: /*!50000union*/."""
    before, *parts = text.split("/*")
    out, inside = [before], False
    for part in parts:
        runs = not inside and part.startswith("!")
        said, end, rest = part.partition("*/")
        inside = not end
        if runs:
            out.append(f" {said.lstrip('!0123456789')} ")
        if end:
            out.append(rest if rest.lstrip()[:1] == "(" else " " + rest)
    return "".join(out)


def _as_names(value: str) -> bool:
    """Is it SQL in the place of a column, a table, a direction to sort in, or behind a condition?"""
    value = _without_remarks(value)
    if not _ACTS.search(value):
        return False
    for pattern, instead in _WIDE:
        value = pattern.sub(instead, value)
    value = value.strip().rstrip(":;,. ")
    for text in dict.fromkeys((_plain_sql(value), value)):
        for k in range(min(max(text.count(")") - text.count("("), 0), 3) + 1):
            open_ = "(" * k
            for statement in (f"SELECT {open_}{text} FROM t", f"SELECT a FROM {open_}{text}", f"SELECT a FROM {open_}SELECT a FROM t ORDER BY a {text}", f"SELECT a FROM t WHERE {open_}a = 1 {text}", f"SELECT a FROM t WHERE {open_}a {text}"):
                if _is_sql(_hash_comments(statement)):
                    return True
    return False


def breaks(value: str) -> bool:
    """Does it leave its quotes, SQL or not? Then an error may be its doing, and trying that out is how an injection is looked for."""
    return any(_leaves(text, quote) >= 0 for text in (value, urllib.parse.unquote(value)) for quote in ("'", '"')) or value.endswith("\\")


def _decoded(value: str):
    """As it came, and with the percent signs taken out as often as there are any. Six hundred times over is no better hidden than twice: it once made this stumble, and with it the look at every other
    field of the request."""
    for n in range(8):
        yield value
        again = urllib.parse.unquote(value if n < 4 else _PERCENTS.sub("%", value)) if "%" in value else value
        if again == value and (again := _UNICODE.sub(lambda m: chr(int(m[1], 16)), value)) == value:
            return
        value = again


@functools.lru_cache(4096)
def injects(value: str, wide: bool = False, anywhere: bool = False) -> bool:
    """Does it leave the place it was typed into, and is what comes out still SQL? `anywhere`: or was it typed where a name stands, or into the brackets of a field's name, or into a form that is a value itself?"""
    for text in _decoded(value):
        if _injects(text, wide, anywhere):
            return True
        if anywhere and ("[" in text or "&" in text) and any(_ACTS.search(x) and _injects(x, wide, True) for x in _INSIDE.findall(text) + [x for _, x in urllib.parse.parse_qsl(text)]):
            return True
    return False


def _injects(value: str, wide: bool, anywhere: bool) -> bool:
    if len(value) < 3 or not (_HAS_QUOTE.search(value) or _DOES.search(value) or "%" in value):
        return False
    if len(value) > _LONG and len(value := _shorter(value)) > 4 * _LONGEST:
        return False                                # megabytes of words, and none of them long
    texts = [value, _plain_sql(value)]
    if wide:
        plainer = value
        for pattern, instead in _WIDE:
            plainer = pattern.sub(instead, plainer)
        texts.append(_plain_sql(plainer))
    if anywhere and (more := _NEXT.sub("; ", value)) != value:
        texts.append(_plain_sql(more))
    for text in dict.fromkeys(texts):
        acts = anywhere and _ACTS.search(text) is not None
        for rest, statement in _statements(text, wide):
            first, more, second = _bare(rest).partition(";")
            if acts and more and not re.search(r"\w", second):
                more = ""                               # nothing comes behind it but the quote we put there
            if (_VERB.match(second) if more else _DOES.search(first)) and (_is_sql(statement) or acts and "#" in statement and _is_sql(_hash_comments(statement))):
                return True
    return anywhere and _as_names(value)
