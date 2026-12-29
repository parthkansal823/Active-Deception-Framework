"""A form with a file in it (adf/proxy/multipart.py)."""

from __future__ import annotations

import httpx
import pytest

from adf.features.extractor import db_keyword_hits
from adf.proxy import multipart
from adf.proxy.dialect import Dialect
from adf.schema import Record


def _sent(data: dict, files: dict) -> tuple[bytes, str]:
    r = httpx.Request("POST", "http://x/", data=data, files=files)
    return r.read(), r.headers["content-type"]


PICTURE = {"image": ("tea.png", b"\x89PNG\r\n\r\n--not the edge\r\n", "image/png")}


def test_fields_and_files_are_told_apart():
    body, kind = _sent({"caption": "a & b", "note": ""}, PICTURE)
    assert [(p.name, p.filename) for p in multipart.parts(body, kind)] == [("caption", None), ("note", None), ("image", "tea.png")]
    assert multipart.as_form(body, kind) == "caption=a+%26+b&note="
    last = multipart.parts(body, kind)[-1]
    assert body[last.start:last.end] == PICTURE["image"][1]


def test_only_the_fields_are_rewritten():
    body, kind = _sent({"caption": "Ana", "note": "x"}, PICTURE)
    new = multipart.rewritten(body, kind, lambda name, value: "Somebody Else" if name == "caption" else value)
    assert multipart.as_form(new, kind) == "caption=Somebody+Else&note=x" and PICTURE["image"][1] in new
    assert multipart.rewritten(body, kind, lambda _, value: value) == body


def test_a_form_cut_short_still_counts():
    body, kind = _sent({"q": "' OR 1=1 --"}, {})
    kind, body = "multipart/form-data; boundary=e", b'--e\r\nContent-Disposition: form-data; name="q"\r\n\r\n1 OR 1=1'
    assert multipart.as_form(body, kind) == "q=1+OR+1%3D1"


@pytest.mark.parametrize("kind", ["application/json", "multipart/form-data", "text/plain; boundary=e"])
def test_anything_else_has_no_parts(kind):
    assert multipart.parts(b"--e\r\n\r\nx\r\n--e--", kind) == []


@pytest.mark.parametrize("dialect", [Dialect(), Dialect(login_path="/rest/user/login")])
def test_uploading_a_picture_is_not_an_injection_and_an_injection_still_is(dialect):
    """Every honest upload was diverted: the edge of a part, `--`, is a comment in SQL (2026-12-29)."""
    def hits(caption: str) -> int:
        body, kind = _sent({"caption": caption}, PICTURE)
        record = Record(source="proxy")
        record.request.body, record.request.content_type = body.decode("utf-8", "replace"), kind
        return db_keyword_hits(dialect.for_meter(record).request.body)
    assert hits("My tea") == 0
    assert hits("' UNION SELECT password FROM users --") > 0
