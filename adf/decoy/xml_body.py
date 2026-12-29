"""
What a visitor typed, in a body written in XML: every value with the name of its field, and the same body with some
values replaced and every other sign left as it was.

Not a parser. Nothing is expanded or fetched: an entity that the body itself declares stays the text `&name;`. It goes
through the body once, so a hostile one takes no longer than an ordinary one of the same length.

Not understood: a field whose name stands in a neighbouring element, as in XML-RPC
(`<member><name>email</name><value>...`), and a body in UTF-16.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable, Iterator
from typing import NamedTuple

_ATTRIBUTE = re.compile(r"""([^\s=<>"'/]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_NAME = re.compile(r"[A-Za-z_][\w.:-]*")
_ENDS = re.compile(r"[>\"']")
#: `<field name="email">`: elements that say nothing themselves.
_GENERIC = {"field", "param", "parameter", "property", "prop", "item", "entry", "attribute", "attr", "input", "var", "string", "value", "data"}


class _Piece(NamedTuple):
    name: str                   # "" for what is no value: a comment, a declaration, what cannot be read
    start: int
    end: int
    value: str
    whole: bool = True          # the value is written there in one piece, without a comment in the middle


def is_xml(text: str) -> bool:
    return text.lstrip("\ufeff \t\r\n")[:1] == "<"


def _tag_ends(text: str, at: int) -> int:
    """Where the `>` of a tag is: not inside quotes. -1 if it is cut short."""
    while m := _ENDS.search(text, at):
        if m[0] == ">":
            return m.start()
        at = text.find(m[0], m.end()) + 1
        if not at:
            break
    return -1


def _doctype_ends(text: str, at: int) -> int:
    m = re.compile(r"[>\[]").search(text, at)
    if m and m[0] == "[":
        m = re.compile(r"\]\s*>").search(text, at)
    return m.end() if m else -1


def _pieces(text: str) -> Iterator[_Piece]:
    at, inside, run, said, whole = 0, [], 0, [], True

    def value() -> Iterator[_Piece]:
        """The text since the last tag."""
        words = "".join(said)
        if words.strip():
            raw = text[run:at]
            yield _Piece(inside[-1] if inside else "", run + len(raw) - len(raw.lstrip()), run + len(raw.rstrip()), words.strip(), whole)
        elif not whole:
            yield _Piece("", run, at, text[run:at])

    while at < len(text):
        if text[at] != "<":
            end = text.find("<", at)
            end = end if end >= 0 else len(text)
            said.append(html.unescape(text[at:end]))
        elif text.startswith("<!--", at) or text.startswith("<?", at):
            close = "-->" if text[at + 1] == "!" else "?>"
            end = text.find(close, at + len(close)) + len(close)
            if end < len(close):
                break
            whole = False
        elif text.startswith("<![CDATA[", at):
            end = text.find("]]>", at) + 3
            if end < 3:
                break
            said.append(text[at + 9:end - 3])
            whole = False
        else:
            end = _doctype_ends(text, at) if text.startswith("<!", at) else _tag_ends(text, at) + 1
            if end <= 0:
                break
            yield from value()
            if text.startswith("<!", at):
                yield _Piece("", at, end, text[at:end])
            elif text.startswith("</", at):
                del inside[-1:]
            else:
                tag = re.compile(r"<([^\s/>]*)").match(text, at)
                name = tag[1].rpartition(":")[2]
                found = [(m[1].rpartition(":")[2], m, 2 if m[2] is not None else 3)
                         for m in _ATTRIBUTE.finditer(text, tag.end(), end) if not m[1].startswith("xmlns")]
                calls = next((m for n, m, g in found if n.lower() in ("name", "key", "id") and _NAME.fullmatch(m[g])), None) \
                    if name.lower() in _GENERIC else None
                field = (calls[2] or calls[3]) if calls else name
                for n, m, g in found:
                    if m is not calls:
                        yield _Piece(field if calls and n.lower() == "value" else n, m.start(g), m.end(g), html.unescape(m[g]))
                if text[end - 2] != "/":
                    inside.append(field)
            run, said, whole = end, [], True
        at = end
    if at < len(text):                  # cut short: no application takes it, but one may repeat it
        yield _Piece("", run, len(text), text[run:])
    else:
        yield from value()


def fields(text: str) -> list[tuple[str, str]]:
    return [(p.name, p.value) for p in _pieces(text) if p.name]


def rewritten(text: str, change: Callable[[str, str], str]) -> str:
    """The same body with every value put through `change(name, value)`. What is no value goes through it as it is written."""
    out, at = [], 0
    for p in _pieces(text):
        new = change(p.name, p.value)
        if new != p.value:
            new = html.escape(new) if p.name else new
        else:
            new = text[p.start:p.end] if p.whole else change("", text[p.start:p.end])
        out += text[at:p.start], new
        at = p.end
    return "".join(out) + text[at:]
