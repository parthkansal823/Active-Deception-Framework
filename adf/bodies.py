"""
One reading of a body for everybody (semester 8)

A detector, a lock, the twin and the application each read what was sent. Where two of them read it differently, an attacker writes it so that the one who watches sees nothing. Juice Shop reads
JSON in UTF-7, or JSON whose content type says "multipart/form-data; boundary=application/json", and nobody here did. WAFFLED (Akhavani et al., arXiv 2503.10846) found 1,207 such requests for
five commercial firewalls.

So what is written in an unusual way is written in the usual one before anybody reads it, and the application gets exactly what was looked at. An ordinary request goes through byte for byte. What
cannot be read at all is refused, or arrives empty: nobody's browser sends it.
"""

from __future__ import annotations

import codecs
import json
import re
import urllib.parse
import zlib

from adf import nested

#: Unpacked. A body of some kilobytes can be one of gigabytes.
MOST = 32 * 2**20

_PARAMETER = re.compile(r""";\s*([^\s=;]+)\s*=\s*("(?:\\.|[^"\\])*"|[^;]*)""")
_XML = re.compile(r"""^\ufeff?\s*<\?xml[^>]{0,200}?encoding\s*=\s*["']([\w.:-]+)["']""", re.I)
_TOKEN = r"[\w!#$&^+.\-]+"
#: A form with files as browsers and the usual libraries write it. Anything else is written anew.
_BOUNDARY = re.compile(r"[\w'()+,.:=?-]{1,70}")
_PLAIN_FORM = re.compile(r'multipart/form-data;\s*(?:charset="?utf-8"?;\s*)?boundary=("?)([^";\s]+)\1(?:;\s*charset="?utf-8"?)?', re.I)
_HEAD = re.compile(rb'Content-Disposition: form-data; name="(?:\\.|[^"\\\r\n])*"(?:; filename="(?:\\.|[^"\\\r\n])*")?(?:; filename\*=[\w.%\'!#$&+^`|~-]+)?'
                   rb'(?:\r\nContent-Type: [\w.+-]+/[\w.+-]+(?:; ?charset="?(?:utf-8|us-ascii)"?)?)?(?:\r\nContent-Length: \d+)?', re.I)


class Refused(ValueError):
    def __init__(self, status: int, why: str) -> None:
        super().__init__(why)
        self.status = status


def at_the_door(headers: list[tuple[bytes, bytes]], body: bytes) -> tuple[list[tuple[bytes, bytes]], bytes, list[str]]:
    """The same request in the usual way of writing it, and what was changed. `headers` themselves come back if nothing was."""
    now, did = _once(headers)
    if not body:
        return (now if did else headers), body, did
    said = {k.lower(): v.decode("latin-1") for k, v in now}
    if packed := [x for x in re.split(r"[\s,]+", said.get(b"content-encoding", "").lower()) if x and x != "identity"]:
        body = _unpacked(body, packed)
        did.append("packed with " + ", ".join(packed))
    if b"content-encoding" in said:
        now = [(k, v) for k, v in now if k.lower() != b"content-encoding"]
    sent = said.get(b"content-type", "")
    kind = _one_type(sent)
    if "multipart/form-data" in kind.lower():
        kind, body, how = _form_with_files(kind, body)
    else:
        kind, body, how = _in_utf8(kind, body)
        body, twice = _names_once(kind, body)
        how += twice
    did += how
    if kind != sent:
        did += [] if how else ["odd content type"]
        now = [(k, kind.encode("latin-1", "replace") if k.lower() == b"content-type" else v) for k, v in now]
    if not did:
        return headers, body, did
    return [(k, str(len(body)).encode() if k.lower() == b"content-length" else v) for k, v in now], body, did


def _once(headers: list[tuple[bytes, bytes]]) -> tuple[list[tuple[bytes, bytes]], list[str]]:
    """Of two content types one was read here and the other one sent on. The first counts. Cookies may come in several lines, and are one."""
    seen, out, did = {}, [], []
    for k, v in headers:
        name = k.lower()
        if name in seen and name in (b"content-type", b"authorization", b"cookie", b"content-encoding"):
            did.append(f"{name.decode()} twice")
            if name in (b"cookie", b"content-encoding"):
                at = seen[name]
                out[at] = (out[at][0], out[at][1] + (b"; " if name == b"cookie" else b", ") + v)
            continue
        seen.setdefault(name, len(out))
        out.append((k, v))
    return (out, did) if did else (list(headers), did)


def _unpacked(body: bytes, packed: list[str]) -> bytes:
    for how in reversed(packed):
        if how not in ("gzip", "x-gzip", "deflate"):
            raise Refused(415, f"packed with {how}")
        try:
            body = _inflated(body, 31) if how != "deflate" else _inflated(body, 15 if body[:1] and body[0] & 15 == 8 and int.from_bytes(body[:2], "big") % 31 == 0 else -15)
        except zlib.error as e:
            raise Refused(400, f"not {how}") from e
    return body


def _inflated(body: bytes, how: int) -> bytes:
    out = b""
    while body:
        one = zlib.decompressobj(how)
        out += one.decompress(body, MOST + 1 - len(out))
        if len(out) > MOST:
            raise Refused(413, "too large when unpacked")
        if not one.eof:
            raise Refused(400, "packed, and cut short")
        body = one.unused_data if how == 31 else b""
    return out


def _one_type(kind: str) -> str:
    """Without a second type in one of its parameters. Some applications look for `application/json` anywhere in it."""
    at = kind.find(";")
    if at < 0:
        return kind
    odd = [m for m in _PARAMETER.finditer(kind, at) if m[1].lower() != "boundary" and re.search(r"\b(?:application|multipart|text)/|json|xml", m[2], re.I)]
    for m in reversed(odd):
        kind = kind[:m.start()] + kind[m.end():]
    return kind


def _parameter(kind: str, name: str) -> str:
    return next((m[2].strip().strip("\"'").strip() for m in _PARAMETER.finditer(kind) if m[1].lower() == name), "")


def _codec(name: str) -> str:
    """As Python calls it, or "" for one that it does not know."""
    try:
        found = codecs.lookup(name)
        b"abcd".decode(found.name, "replace")       # rot13 and gzip are codecs too, but none for text
        return {"ascii": "utf-8", "utf-8-sig": "utf-8"}.get(found.name, found.name)
    except (LookupError, ValueError, UnicodeError):
        return ""


def _in_utf8(kind: str, body: bytes) -> tuple[str, bytes, list[str]]:
    """Text of any other encoding, in UTF-8. Pictures and the like are left alone."""
    low = kind.lower()
    if low and not re.search(r"json|xml|text/|x-www-form-urlencoded|javascript|graphql", low):
        return kind, body, []
    declared = _parameter(kind, "charset")
    found = "" if declared else _found(body)
    written = _XML.match(body[:400].decode("latin-1")) if b"<?" in body[:40] else None
    name = declared or (found if found != "utf-8-sig" else "utf-8") or (written[1] if written else "utf-8")
    codec = _codec(name)
    if codec == "utf-8" or not codec:
        less = body[3:] if body[:3] == codecs.BOM_UTF8 else body
        if not codec:                               # we read UTF-8, so the application does
            if written and not declared:
                less = _declared(less.decode("latin-1"), written).encode("latin-1")
            return _said_utf8(kind), less, [f"in an unknown {name[:20]}"]
        return kind, less, ["with a byte order mark"] if less is not body else []
    if "form-urlencoded" in low:
        plain = b"\0" not in body and max(body) < 128 and (b"=" in body or b"&" in body)
        text = body.decode("ascii" if plain else codec, "replace").lstrip("\ufeff")
        body = urllib.parse.urlencode(urllib.parse.parse_qsl(text, keep_blank_values=True, encoding=codec, errors="replace")).encode()
    else:
        text = body.decode(codec, "replace").lstrip("\ufeff")
        body = (_declared(text, m) if (m := _XML.match(text[:400])) else text).encode("utf-8", "replace")
    return _said_utf8(kind), body, [f"in {codec}"]


def _found(body: bytes) -> str:
    """The alphabet that JSON and XML can be told by without a word about it. Two zero bytes at the beginning of anything else say nothing."""
    if body[:3] != codecs.BOM_UTF8 and body[:2] not in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) and b"\0" not in body[:4]:
        return ""
    name = json.detect_encoding(body)
    return name if body[:400 - 400 % 4].decode(name, "replace").lstrip("\ufeff \t\r\n")[:1] in ("{", "[", "<", '"') else ""


def _declared(text: str, found: re.Match) -> str:
    return text[:found.start(1)] + "utf-8" + text[found.end(1):]


def _said_utf8(kind: str) -> str:
    for m in reversed([m for m in _PARAMETER.finditer(kind) if m[1].lower() == "charset"]):
        kind = kind[:m.start()] + "; charset=utf-8" + kind[m.end():]
    return kind


def _names_once(kind: str, body: bytes) -> tuple[bytes, list[str]]:
    """{"email": "x", "email": "y"} is x for some applications and y for others. Only the last one is sent on, which is the one Python and JavaScript take."""
    start = body.lstrip()[:1]
    if start not in (b"{", b"[") or body.count(b":") < 2 or nested.too_deep(body):
        return body, []
    twice = []

    def one(pairs):
        twice.append(len({k for k, _ in pairs}) < len(pairs))
        return dict(pairs)
    try:
        doc = json.loads(body, object_pairs_hook=one)
    except (ValueError, RecursionError):
        return body, []
    return (json.dumps(nested.all_whole(doc), ensure_ascii=False).encode(), ["a name twice in JSON"]) if any(twice) else (body, [])


def _form_with_files(kind: str, body: bytes) -> tuple[str, bytes, list[str]]:
    if (m := _PLAIN_FORM.fullmatch(kind.strip())) and _BOUNDARY.fullmatch(m[2]) and _is_plain(body, m[2].encode()):
        return kind, body, []
    from adf.proxy import multipart
    edge = b"----form" + format(zlib.crc32(body), "08x").encode()
    while edge in body:
        edge += b"x"
    out = []
    for p in multipart.parts(body, kind):
        value, inside = body[p.start:p.end], _parameter(p.kind, "charset")
        if p.filename is None and inside and (codec := _codec(inside)) not in ("", "utf-8"):
            value = value.decode(codec, "replace").encode("utf-8", "replace")
        name = "".join(f'; {what}="' + re.sub(r'(?<!\\)"', "%22", x.replace("\r", " ").replace("\n", " ")) + '"' for what, x in (("name", p.name), ("filename", p.filename)) if x is not None)
        own = re.match(rf"\s*({_TOKEN}/{_TOKEN})", p.kind)
        out.append(b"--" + edge + b"\r\nContent-Disposition: form-data" + name.encode("utf-8", "replace") + (b"\r\nContent-Type: " + own[1].encode() if own else b"")
                   + b"\r\n\r\n" + value + b"\r\n")
    return "multipart/form-data; boundary=" + edge.decode(), b"".join(out) + b"--" + edge + b"--\r\n", ["a form written in an odd way"]


def _is_plain(body: bytes, edge: bytes) -> bool:
    if not body.startswith(b"--" + edge + b"\r\n"):
        return False
    *some, last = body[len(edge) + 4:].split(b"\r\n--" + edge)
    if last.strip(b"\r\n") != b"--":
        return False
    for n, one in enumerate(some):
        if n and not one.startswith(b"\r\n"):
            return False
        head, end, _ = one[2 * bool(n):].partition(b"\r\n\r\n")
        if not end or not _HEAD.fullmatch(head):
            return False
    return True
