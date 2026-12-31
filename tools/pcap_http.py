"""
The requests and the answers in a recording of a network (semester 8)

For recordings that others have made (tools/recorded_eval.py). Only what is needed for them: the old format of tcpdump, IPv4 and IPv6, HTTP/1 without TLS. The bytes of each side of a
connection are put in the order of their numbers, whatever came twice counts once, and where something is missing the rest of that side is not used: better no answer than half of one.
A recording is data of strangers. Nothing in it is run or unpacked anywhere but in memory.
"""

from __future__ import annotations

import http.client
import io
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field

#: bytes before the IP packet: Ethernet, Linux "any" in its two versions, no header at all
_HEAD = {1: 14, 113: 16, 276: 20, 101: 0}
MOST = 32 << 20                 # an answer that grows beyond this when unpacked is cut


@dataclass
class Exchange:
    at: float                   # when the last byte of the request was seen
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes
    client: tuple[str, int]
    server: tuple[str, int]
    status: int = 0             # 0: no answer in the recording
    answer_headers: list[tuple[str, str]] = field(default_factory=list)
    answer: bytes = b""

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    @property
    def text(self) -> str:
        return self.answer.decode("utf-8", "replace")


def packets(raw: bytes) -> Iterator[tuple[float, bytes]]:
    """(time, IP packet)"""
    order = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}.get(raw[:4])
    if order is None:
        raise ValueError("not a recording in the format of tcpdump")
    end, parts = order
    link = struct.unpack(end + "I", raw[20:24])[0] & 0xFFFF
    skip, i = _HEAD[link], 24
    while i + 16 <= len(raw):
        sec, sub, kept, _ = struct.unpack(end + "IIII", raw[i:i + 16])
        data, i = raw[i + 16:i + 16 + kept], i + 16 + kept
        extra = 4 if link == 1 and data[12:14] == b"\x81\x00" else 0
        yield sec + sub / parts, data[skip + extra:]


@dataclass
class _Side:
    first: int | None = None                    # the number of the first byte
    pieces: dict[int, bytes] = field(default_factory=dict)
    times: list[tuple[int, float]] = field(default_factory=list)

    def add(self, number: int, data: bytes, at: float) -> None:
        if self.first is None:                  # the beginning was not recorded
            self.first = number
        where = (number - self.first) & 0xFFFFFFFF
        if data and where < 1 << 31 and len(data) > len(self.pieces.get(where, b"")):
            self.pieces[where] = data
            self.times.append((where + len(data), at))

    def bytes(self) -> bytes:
        out = bytearray()
        for where in sorted(self.pieces):
            if where > len(out):
                break
            out += self.pieces[where][len(out) - where:]
        return bytes(out)

    def when(self, upto: int) -> float:
        """The first moment at which everything before `upto` had been there."""
        have, last = 0, 0.0
        for end, at in self.times:
            have, last = max(have, end), at
            if have >= upto:
                break
        return last


def connections(raw: bytes) -> list[tuple[tuple[str, int], tuple[str, int], _Side, _Side]]:
    """(client, server, what the client sent, what the server sent)"""
    open_: dict[tuple, tuple] = {}
    out = []
    for at, ip in packets(raw):
        if len(ip) < 40:
            continue
        if ip[0] >> 4 == 4:
            size, total, kind = (ip[0] & 15) * 4, struct.unpack(">H", ip[2:4])[0], ip[9]
            a, b = (".".join(map(str, ip[k:k + 4])) for k in (12, 16))
        elif ip[0] >> 4 == 6:
            size, total, kind = 40, 40 + struct.unpack(">H", ip[4:6])[0], ip[6]
            a, b = (ip[k:k + 16].hex(":", 2) for k in (8, 24))
        else:
            continue
        if kind != 6:
            continue
        tcp = ip[size:total or len(ip)]         # 0: the card cuts it up only later
        if len(tcp) < 20:
            continue
        p, q, number = struct.unpack(">HHI", tcp[:8])
        flags, data = tcp[13], tcp[(tcp[12] >> 4) * 4:]
        me, other = (a, p), (b, q)
        if flags & 2 and not flags & 16:        # a new connection, perhaps from a port that has been used before
            known = open_.get((me, other))
            if known is None or known[2].pieces:
                open_[me, other] = (me, other, _Side(number + 1 & 0xFFFFFFFF), _Side())
                out.append(open_[me, other])
            continue
        if flags & 2:
            if (other, me) in open_ and not open_[other, me][3].pieces:
                open_[other, me][3].first = number + 1 & 0xFFFFFFFF
            continue
        if (me, other) in open_:
            open_[me, other][2].add(number, data, at)
        elif (other, me) in open_:
            open_[other, me][3].add(number, data, at)
    return out


class _Pipe:
    """What http.client takes for a socket."""

    def __init__(self, data: bytes) -> None:
        self.file = io.BytesIO(data)
        self.file.close = lambda: None          # the next answer stands behind this one

    def makefile(self, *_a, **_k) -> io.BytesIO:
        return self.file


def _head(data: bytes, i: int) -> tuple[bytes, list[tuple[str, str]], int] | None:
    end = data.find(b"\r\n\r\n", i)
    if end < 0:
        return None
    first, *rest = data[i:end].split(b"\r\n")
    pairs = [line.decode("latin-1").partition(":") for line in rest]
    return first, [(k.strip(), v.strip()) for k, _, v in pairs], end + 4


def _requests(side: _Side) -> list[tuple[float, str, str, list, bytes]]:
    data, i, out = side.bytes(), 0, []
    while (got := _head(data, i)) is not None:
        first, headers, j = got
        words = first.decode("utf-8", "replace").split(" ")
        if len(words) < 3 or not words[-1].startswith("HTTP/"):
            break
        said = {k.lower(): v for k, v in headers}
        if "chunked" in said.get("transfer-encoding", "").lower():
            body = bytearray()
            while (line := data.find(b"\r\n", j)) >= 0:
                try:
                    size = int(data[j:line].split(b";")[0], 16)
                except ValueError:
                    return out
                body += data[line + 2:line + 2 + size]
                j = line + 4 + size
                if not size:
                    break
            body = bytes(body)
        else:
            size = int(said["content-length"]) if said.get("content-length", "").isdigit() else 0
            body, j = data[j:j + size], j + size
        out.append((side.when(min(j, len(data))), words[0], " ".join(words[1:-1]), headers, body))
        i = j
    return out


def unpacked(body: bytes, how: str) -> bytes:
    for name in reversed([x.strip().lower() for x in how.split(",") if x.strip()]):
        if name in ("gzip", "x-gzip", "deflate"):
            for bits in ((31,) if "gzip" in name else (15, -15)):
                try:
                    body = zlib.decompressobj(bits).decompress(body, MOST)
                    break
                except zlib.error:
                    continue
    return body


def exchanges(raw: bytes, port: int) -> list[Exchange]:
    """Everything asked of a server on `port`, in the order in which it was asked."""
    out = []
    for client, server, asked, told in connections(raw):
        if server[1] != port:
            continue
        told_all = told.bytes()
        pipe = _Pipe(told_all)
        for at, method, path, headers, body in _requests(asked):
            x = Exchange(at, method, path, headers, body, client, server)
            out.append(x)
            try:
                if told_all.find(b"\r\n\r\n", pipe.file.tell()) < 0:
                    raise ValueError("a head that is cut off looks like a whole one to http.client")
                r = http.client.HTTPResponse(pipe, method=method)
                r.begin()
                data = r.read()
            except (http.client.HTTPException, ValueError, OSError):
                pipe.file.seek(0, io.SEEK_END)  # cut off, or no answer: nothing behind it can be trusted
                continue
            x.status, x.answer_headers, x.answer = r.status, r.getheaders(), unpacked(data, r.getheader("content-encoding") or "")
    return sorted(out, key=lambda x: x.at)
