"""The reader of network recordings (tools/pcap_http.py), with recordings made by hand."""

import gzip
import struct

import pytest

from tools import pcap_http as P

ME, IT = ("10.0.0.2", 40000), ("10.0.0.3", 80)


def _packet(a, b, number: int, data: bytes = b"", flags: int = 16) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", a[1], b[1], number & 0xFFFFFFFF, 0, 5 << 4, flags, 65535, 0, 0) + data
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + bytes(map(int, a[0].split("."))) + bytes(map(int, b[0].split("."))) + tcp
    return b"\0" * 12 + b"\x08\x00" + ip


def _recording(*what: bytes) -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", 100 + i, 0, len(p), len(p)) + p for i, p in enumerate(what))


def _hello(n: int = 1000, m: int = 5000) -> list[bytes]:
    return [_packet(ME, IT, n - 1, flags=2), _packet(IT, ME, m - 1, flags=18)]


def test_two_requests_on_one_connection_in_pieces_twice_and_in_the_wrong_order():
    ask = b"GET /a?q=1 HTTP/1.1\r\nHost: x\r\n\r\n"
    post = b"POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
    packed = gzip.compress(b"hello")
    one = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(packed) + packed
    two = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
    n, m = 1000, 5000
    got = P.exchanges(_recording(*_hello(), _packet(ME, IT, n, ask), _packet(IT, ME, m + 20, one[20:]), _packet(IT, ME, m, one[:20]), _packet(IT, ME, m, one[:20]),
                                 _packet(ME, IT, n + len(ask), post[:50]), _packet(ME, IT, n + len(ask) + 50, post[50:]), _packet(IT, ME, m + len(one), two)), 80)
    assert [(x.method, x.path, x.body, x.status, x.text, x.at) for x in got] == [("GET", "/a?q=1", b"", 200, "hello", 102.0), ("POST", "/b", b'{"a":1}', 201, "abcde", 107.0)]
    assert got[0].header("host") == "x" and P.exchanges(_recording(*_hello(), _packet(ME, IT, n, ask)), 3000) == []


def test_nothing_is_made_up_where_something_is_missing():
    ask = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n"
    said = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789"
    got = P.exchanges(_recording(*_hello(), _packet(ME, IT, 1000, ask), _packet(IT, ME, 5000, said[:30]), _packet(IT, ME, 5040, said[40:])), 80)
    assert [(x.path, x.status, x.answer) for x in got] == [("/a", 0, b""), ("/b", 0, b"")]


def test_a_head_has_no_body_a_port_is_used_again_and_numbers_go_round():
    n = m = 0xFFFFFFF0
    first = [_packet(ME, IT, n - 1, flags=2), _packet(IT, ME, m - 1, flags=18), _packet(ME, IT, n, b"HEAD /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n"),
             _packet(IT, ME, m, b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno")]
    again = [*_hello(77, 88), _packet(ME, IT, 77, b"GET /c HTTP/1.0\r\n\r\n"), _packet(IT, ME, 88, b"HTTP/1.0 200 OK\r\n\r\nto the end")]
    assert [(x.path, x.status, x.text) for x in P.exchanges(_recording(*first, *again), 80)] == [("/a", 200, ""), ("/b", 404, "no"), ("/c", 200, "to the end")]


def test_another_format_is_refused():
    with pytest.raises(ValueError):
        P.exchanges(b"\x0a\x0d\x0d\x0a" + b"\0" * 40, 80)
