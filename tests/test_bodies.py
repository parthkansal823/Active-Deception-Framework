"""
Everybody reads the same body (adf/bodies.py): the detector, a lock, the twin and the application. Each of the odd ones here was read by Juice Shop, or by a server of its kind, and by nobody on our side.
"""

from __future__ import annotations

import gzip
import json
import urllib.parse
import zlib

import httpx
import pytest

from adf import bodies
from adf.features.second import typed_values
from adf.meter.sql_shape import injects
from adf.proxy import multipart
from adf.proxy.dialect import Dialect
from tests import test_twin as base
from tests.test_nothing_unwritten import _lines
from tests.test_own_view import folder, shop  # noqa: F401
from tests.test_second_detector import _record

BAD = "' OR 1=1--"
TEXT = json.dumps({"email": BAD, "password": "x"})
FORM = urllib.parse.urlencode({"email": BAD, "password": "x"})
JSON, URLENCODED = "application/json", "application/x-www-form-urlencoded"
XML = '<?xml version="1.0" encoding="{}"?><a>it\'s</a>'
EDGE = "----WebKitFormBoundaryabc123"


def _form(edge: str = EDGE, name: str = 'name="email"', extra: bytes = b"", value: bytes = BAD.encode(), before: bytes = b"") -> bytes:
    e = b"--" + edge.encode()
    return (before + e + b"\r\nContent-Disposition: form-data; " + name.encode() + extra + b"\r\n\r\n" + value + b"\r\n" + e
            + b'\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x00\r\n' + e + b"--\r\n")


def _door(body: bytes, *said: tuple[str, str]):
    sent = [(b"host", b"shop.test"), *((k.lower().encode(), v.encode("latin-1")) for k, v in said), (b"content-length", str(len(body)).encode())]
    now, there, did = bodies.at_the_door(sent, body)
    heads = dict(now)
    assert len(now) == len(heads) and int(heads[b"content-length"]) == len(there)
    return heads.get(b"content-type", b"").decode("latin-1"), there, did, now is sent


@pytest.mark.parametrize("body, kind", [
    (TEXT.encode(), JSON), (TEXT.encode(), "application/json; charset=UTF-8"), (b'{"a": 1.10, "b": "\xe2\x82\xac"}', "application/vnd.api+json"), (FORM.encode(), URLENCODED), (b"name=Jos%E9", URLENCODED),
    (_form(), f"multipart/form-data; boundary={EDGE}"), (_form("abc"), 'multipart/form-data; boundary="abc"'), (b"\x00\x01\x02 anything", ""), (b"\x00\x00\x01\x00", "image/x-icon"), (b"\xff\xd8\xff", "image/jpeg"),
    (XML.format("UTF-8").encode(), "text/xml"), (b"Jos\xe9", "text/plain"), (b"", JSON), (b"\x00\x00\x00\x02hi", "application/grpc-web+proto"), (b'{"a": [1, 2', JSON)])
def test_what_browsers_and_libraries_send_is_not_touched(body, kind):
    there, now, did, same = _door(body, *([("Content-Type", kind)] if kind else []))
    assert now == body and there == kind and not did and same


def test_forms_as_httpx_writes_them_are_not_touched():
    for files in ({"f": ('ü "x".png', b"\x89PNG\r\n--", "image/png")}, {"f": ("a.txt", b"x")}, [("a", ("1", b"1")), ("a", ("2", b"2"))]):
        r = httpx.Request("POST", "http://a/", data={"a": "1", "b": "é"}, files=files)
        r.read()
        assert _door(r.content, ("Content-Type", r.headers["content-type"]))[1:] == (r.content, [], True)


@pytest.mark.parametrize("name", ["utf-16", "utf-16le", "utf-16be", "utf-7", "utf-32", "ibm037", "latin-1"])
def test_json_in_any_alphabet_is_the_same_json(name):
    kind, body, did, _ = _door(TEXT.encode(name), ("Content-Type", f"{JSON}; charset={name}"))
    assert (kind, body) == (f"{JSON}; charset=utf-8", TEXT.encode()) and did


def test_and_if_it_does_not_say_which():
    for body in (TEXT.encode("utf-16"), TEXT.encode("utf-16-be"), TEXT.encode("utf-32-le"), b"\xef\xbb\xbf" + TEXT.encode()):
        assert _door(body, ("Content-Type", JSON))[1] == TEXT.encode()


def test_an_alphabet_that_nobody_knows_is_ours():
    """A server that knows it, and we do not, is told what we have read."""
    for name in ("rot13", "hex", "nonsense", "zlib", "x-\xe9"):
        assert _door(TEXT.encode(), ("Content-Type", f"{JSON}; charset={name}"))[:2] == (f"{JSON}; charset=utf-8", TEXT.encode())


def test_a_form_in_another_alphabet():
    said = b"&".join(b"=".join(urllib.parse.quote_from_bytes(x.encode("cp037")).encode() for x in pair) for pair in (("email", BAD), ("password", "x")))
    assert urllib.parse.parse_qs(_door(said, ("Content-Type", f"{URLENCODED}; charset=ibm037"))[1].decode()) == {"email": [BAD], "password": ["x"]}
    assert _door(b"name=Jos%E9", ("Content-Type", f"{URLENCODED}; charset=iso-8859-1"))[1] == b"name=Jos%C3%A9"


def test_xml_that_names_its_alphabet_itself():
    for name in ("utf-16", "utf-7"):
        assert _door(XML.format(name).encode(name), ("Content-Type", "text/xml"))[1] == XML.format("utf-8").encode()


def test_what_is_packed_is_unpacked():
    small = zlib.compressobj(wbits=-15)
    for how, body in (("gzip", gzip.compress(TEXT.encode())), ("deflate", zlib.compress(TEXT.encode())), ("deflate", small.compress(TEXT.encode()) + small.flush()), ("identity", TEXT.encode()),
                      ("gzip, gzip", gzip.compress(gzip.compress(TEXT.encode()))), ("GZIP", gzip.compress(TEXT[:9].encode()) + gzip.compress(TEXT[9:].encode()))):
        assert _door(body, ("Content-Type", JSON), ("Content-Encoding", how))[1] == TEXT.encode(), how


@pytest.mark.parametrize("how, body, status", [("br", b"x", 415), ("gzip", b"x", 400), ("gzip", gzip.compress(b"abc" * 99)[:-9], 400), ("gzip", gzip.compress(bytes(bodies.MOST + 1)), 413),
                                               ("gzip, gzip", gzip.compress(gzip.compress(bytes(bodies.MOST + 1))), 413)])
def test_and_what_cannot_be_is_refused(how, body, status):
    with pytest.raises(bodies.Refused) as e:
        _door(body, ("Content-Type", JSON), ("Content-Encoding", how))
    assert e.value.status == status


@pytest.mark.parametrize("kind", [f"multipart/form-data; boundary={JSON}", f"text/plain; x={JSON}", "image/png; q=\"application/xml\""])
def test_a_second_type_in_a_parameter_is_gone(kind):
    there, body, did, _ = _door(TEXT.encode(), ("Content-Type", kind))
    assert "json" not in there and "xml" not in there and did and (body == TEXT.encode() or not multipart.parts(body, there))


def test_of_two_types_the_first_counts_and_cookies_are_one():
    now, _, did = bodies.at_the_door([(b"Content-Type", b"image/png"), (b"content-type", b"application/json"), (b"cookie", b"a=1"), (b"cookie", b"b=2"), (b"accept", b"x"), (b"accept", b"y")], b"x")
    assert now == [(b"Content-Type", b"image/png"), (b"cookie", b"a=1; b=2"), (b"accept", b"x"), (b"accept", b"y")] and len(did) == 2


def test_of_two_fields_with_one_name_the_last_one_is_sent_on():
    assert json.loads(_door(b'{"n": 1, "email": "x", "in": [{"a": 1, "a": 2}], "email": "y"}', ("Content-Type", JSON))[1]) == {"n": 1, "email": "y", "in": [{"a": 2}]}


@pytest.mark.parametrize("body, kind", [
    (_form("abc", before=b"hello\r\n"), "multipart/form-data; boundary=abc"), (_form("abc", extra=b"\r\nContent-Type: text/plain; charset=utf-7", value=BAD.encode("utf-7")), "multipart/form-data; boundary=abc"),
    (_form("abc", extra=b"\r\nX-Odd: 1"), "multipart/form-data; boundary=abc"), (_form("abc").replace(b"form-data; name", b"form-data;  name"), "multipart/form-data; boundary=abc; foo=bar"), (_form("a/b"), "multipart/form-data; boundary=a/b")])
def test_an_odd_form_is_written_anew_as_we_read_it(body, kind):
    there, now, did, _ = _door(body, ("Content-Type", kind))
    first, second = multipart.parts(now, there)
    assert did and now[first.start:first.end] == BAD.encode() and first.name == "email" and (second.name, second.filename, now[second.start:second.end]) == ("f", "a.png", b"\x89PNG\r\n\x00")
    assert _door(now, ("Content-Type", there))[1:] == (now, [], True), "and the second time it is an ordinary one"


def test_a_form_that_cannot_be_read_arrives_empty():
    there, now, did, _ = _door(_form("abc").replace(b"\r\n", b"\n"), ("Content-Type", "multipart/form-data; boundary=abc"))
    assert did and not multipart.parts(now, there) and BAD.encode() not in now


# -- in the proxy -------------------------------------------------------------

def test_the_application_gets_what_was_looked_at(shop):  # noqa: F811
    c = shop.visitor()
    c.get("/goods")
    body = json.dumps({"say": "blue pot"}).encode("utf-16")
    r = c.post("/echo", content=gzip.compress(body), headers={"content-type": "application/json; charset=utf-16", "content-encoding": "gzip"})
    assert r.status_code == 200
    last = _lines(shop)[-1]
    assert json.loads(last["request"]["body"]) == {"say": "blue pot"} and "packed with gzip, in utf-16" in last["run"]["notes"]


def test_what_cannot_be_unpacked_is_refused_and_written_down(shop):  # noqa: F811
    c = shop.visitor()
    c.get("/goods")
    r = c.post("/echo", content=b"no", headers={"content-type": JSON, "content-encoding": "gzip"})
    assert r.status_code == 400 and "refused: not gzip" in _lines(shop)[-1]["run"]["notes"]


def test_the_second_detector_reads_to_the_end_and_the_first_as_far_as_in_semester_7(folder, tmp_path):  # noqa: F811
    proxy = base.build(folder, tmp_path)
    seen = []
    watch = type(proxy.dialect).for_meter
    long = json.dumps({"note": "blue pot " * 2000, "say": BAD})
    for second in (False, True):
        proxy.dialect = Dialect(second=second)
        object.__setattr__(proxy.dialect, "for_meter", lambda record, d=proxy.dialect: seen.append(record.request.body) or watch(d, record))
        proxy.visitor().post("/echo", content=long, headers={"content-type": JSON})
        assert {len(x) for x in seen} == {len(long) if second else 8192}
        seen.clear()
    last = _lines(proxy)[-1]["request"]
    assert len(last["body"]) == 8192, "the log keeps the beginning"


# -- the second detector --------------------------------------------------------

@pytest.mark.parametrize("body, kind", [
    (TEXT, "text/plain"), (TEXT, ""), (TEXT, "application/JSON"), (FORM, "text/plain"), (FORM, ""), (XML.format("utf-8").replace("it's", BAD), "application/xml"),
    (json.dumps({"note": "x " * 9000, "say": BAD}), JSON), (json.dumps({"a": "1%" + "25" * 900, "say": BAD}), JSON), (json.dumps({"say": "x " * 30000 + BAD}), JSON),
    (_form(value=b"O'Brien").replace(b"--" + EDGE.encode(), b"--" + EDGE.encode() + b'\r\nContent-Disposition: form-data; name="n"\r\n\r\n' + BAD.encode() + b"\r\n--" + EDGE.encode(), 1).decode("latin-1"), f"multipart/form-data; boundary={EDGE}")])
def test_an_injection_is_seen_wherever_it_stands(body, kind):
    d = Dialect(second=True, names=True)
    assert any(injects(v) for v in typed_values(d.for_meter(_record("/reviews", method="POST", body=body, content_type=kind))))


@pytest.mark.parametrize("body", [FORM + "&email=x", "email=x&" + FORM, FORM.replace("email=", "email%5B%5D="), FORM.replace("email=", "email[0][a]=")])
def test_a_log_in_form_with_several_names_has_several(body):
    """Express makes a list of them, and a list is pasted into a statement as well."""
    d = Dialect("/enter", "email", second=True)
    assert any(injects(v) for v in typed_values(d.for_meter(_record("/enter", method="POST", body=body, content_type=URLENCODED))))
