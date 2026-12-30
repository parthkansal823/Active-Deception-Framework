"""
An application that takes XML, behind own view (adf/decoy/xml_body.py). Until 2026-12-29 the proxy knew the values
in such a body only if it had met them before: what a newcomer typed reached the twin as it was, for everybody to read.
"""

from __future__ import annotations

import sqlite3
import time
import xml.etree.ElementTree as ET

import pytest
from fastapi import Request, Response

from adf.decoy import xml_body
from adf.proxy.ownview import OwnView
from tests import test_own_view, test_twin as base
from tests.test_own_view import ANA, _login, folder, sha1  # noqa: F401  (a fixture)
from tests.test_own_view_restart import DECLARED, _dump


def _with_xml(path):
    app = test_own_view._shop(path)

    def run(q, *a):
        c = sqlite3.connect(path)
        try:
            rows = c.execute(q, a).fetchall()
            c.commit()
            return rows
        finally:
            c.close()

    @app.post("/xml/members")
    async def join(request: Request):
        d = {x.tag.rpartition("}")[2]: x.text for x in ET.fromstring(await request.body()).iter()}
        run("INSERT INTO members (email, pwd, role) VALUES (?,?,'buyer')", d["email"], sha1(d["password"]))
        return Response(f"<joined><email>{d['email']}</email></joined>", media_type="application/xml")

    @app.post("/xml/deliveries/{n}")
    async def add(n: int, request: Request):
        x = ET.fromstring(await request.body())
        run("INSERT INTO deliveries (member_id, full_name, street, phone) VALUES (?,?,?,?)", n, x.get("full_name"), x.findtext("street"), x.findtext("phone"))
        return Response(ET.tostring(x), media_type="text/xml")
    return app


@pytest.fixture
def shop(folder, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(base, "_plain_shop", base._shop, raising=False)
    monkeypatch.setattr(base, "_shop", _with_xml)
    proxy = base.build(folder, tmp_path)
    proxy.own_view = OwnView(proxy, DECLARED.get)
    proxy.meter, proxy.policy, proxy.score_before_forward = None, None, False
    proxy.real = lambda q, *a: sqlite3.connect(folder / "source.sqlite").execute(q, a).fetchall()
    return proxy


@pytest.mark.parametrize("body", [
    "<?xml version='1.0'?>\n<member>\n  <email>noor@mail.test</email>\n  <password>Quilt &amp; 7731</password>\n</member>",
    '<m:member xmlns:m="urn:x"><m:email>noor&#64;mail.test</m:email><m:password><![CDATA[Quilt & 7731]]></m:password></m:member>',
    "\ufeff<!DOCTYPE member><member><!-- <email>x</email> --><email>noor@<!-- here -->mail.test</email><password>Quilt &#x26; 7731</password></member>",
])
def test_who_joins_in_xml_is_invented_to_others(shop, body):
    c = shop.visitor()
    r = c.post("/xml/members", content=body.encode(), headers={"content-type": "application/xml"})
    assert r.status_code == 200 and r.text == "<joined><email>noor@mail.test</email></joined>", "as they typed it"
    assert shop.real("SELECT pwd FROM members WHERE email = 'noor@mail.test'") == [(sha1("Quilt & 7731"),)]
    # not "noor" alone: one in twenty invented people is called so, by chance
    assert not any("noor@" in told or "Quilt" in told for told in shop.transport.told if told.startswith("http://decoy"))
    assert "noor@mail.test" not in _dump(shop) and sha1("Quilt & 7731") not in _dump(shop)
    assert _login(c, "noor@mail.test", "Quilt & 7731") == 200 and c.get("/me").json()["email"] == "noor@mail.test"


def test_a_value_in_an_attribute(shop):
    c = shop.visitor()
    _login(c, ANA[1], ANA[2])
    body = '<delivery full_name="Zed &quot;Z&quot; Newcomer" kind=\'gift\'><street>3 Unseen Road</street><phone>5550107</phone></delivery>'
    r = c.post("/xml/deliveries/2", content=body, headers={"content-type": "text/xml; charset=utf-8"})
    assert ET.fromstring(r.content).attrib == {"full_name": 'Zed "Z" Newcomer', "kind": "gift"}
    assert ['Zed "Z" Newcomer', "3 Unseen Road", "5550107"] in c.get("/me").json()["deliveries"]
    assert not any(x in _dump(shop) for x in ("Zed", "Unseen", "5550107"))


def test_only_the_values_change():
    body = '<?pi a="1"?><a  b = "1" ><!-- n --><email >\n one \n</email><x/><y z=\'2\'/>tail</a>\n'
    assert xml_body.rewritten(body, lambda name, value: value) == body
    assert xml_body.fields(body) == [("b", "1"), ("email", "one"), ("z", "2"), ("a", "tail")]
    out = xml_body.rewritten(body, lambda name, value: "<&\"'>" if name in ("email", "z") else value)
    assert out == body.replace("one", "&lt;&amp;&quot;&#x27;&gt;").replace("'2'", "'&lt;&amp;&quot;&#x27;&gt;'")


def test_a_field_can_be_named_by_an_attribute():
    assert xml_body.fields('<form><field name="email">a@b.test</field><person name="Noor">x</person></form>') == [
        ("email", "a@b.test"), ("name", "Noor"), ("person", "x")]


@pytest.mark.parametrize("bad", ["<a", "<a b='", "<a><!-- ", "<a><![CDATA[x", "<!DOCTYPE a [<!ENTITY x 'y'>", "<?x", "<", "<a>x</a><b"])
def test_what_is_cut_short_is_still_looked_at(bad):
    """No application reads it, but one may repeat it in an error page: known values are still put out of it."""
    assert xml_body.rewritten(bad, lambda name, value: value) == bad
    assert xml_body.rewritten(bad + " noor@mail.test", lambda name, value: value.replace("noor@mail.test", "x")) == bad + " x"


@pytest.mark.parametrize("piece", ["<!--", "<a ", "<a b='", "<![CDATA[", "<", "<!DOCTYPE [", "<?", "&#64;", "<a>", "]]>", '"'])
def test_a_hostile_body_takes_no_longer_than_an_ordinary_one(piece):
    began = time.perf_counter()
    xml_body.rewritten("<a>" + piece * (400_000 // len(piece)), lambda name, value: value)
    assert time.perf_counter() - began < 3


def test_nothing_is_expanded():
    lol = '<!DOCTYPE l [<!ENTITY a "ha"><!ENTITY b "&a;&a;">]><l><email>&b;</email></l>'
    assert ("email", "&b;") in xml_body.fields(lol) and xml_body.rewritten(lol, lambda name, value: value) == lol


def test_a_body_without_a_type_is_read_as_well(shop):
    """An application need not ask for the header."""
    c = shop.visitor()
    c.post("/xml/members", content=b"<m><email>noor@mail.test</email><password>Quilt-7731</password></m>")
    c.post("/members", content=b'{"email": "omar@mail.test", "password": "Quilt-7732"}')
    assert len(shop.real("SELECT 1 FROM members WHERE email IN ('noor@mail.test', 'omar@mail.test')")) == 2
    assert not any(x in _dump(shop) for x in ("noor@", "omar@", sha1("Quilt-7731"), sha1("Quilt-7732")))
