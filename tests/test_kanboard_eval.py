"""The visitors of the sixth application fill in forms as a browser does. Without the application."""

from __future__ import annotations

import json
import random

import httpx
from bs4 import BeautifulSoup

from tools import kanboard_eval as K

PAGE = """<form action="/?controller=SearchController"><input name="search"></form>
<form action="/?controller=TaskCreationController&amp;action=save" method="post"><input type="hidden" name="csrf_token" value="s3cret"><input name="title" value=""><input type="checkbox" name="another_task" value="1">
<input type="checkbox" name="remember" value="1" checked><select name="color_id"><option value="a">A</option><option value="b" selected>B</option></select><select name="owner"><option value="0">none</option></select>
<textarea name="text">
two
lines</textarea><input type="hidden" name="tags[]" value=""><input type="file" name="f"><button name="go">Go</button></form>"""


def test_a_form_is_sent_with_all_that_stands_in_it():
    form = BeautifulSoup(PAGE, "html.parser").find_all("form")[1]
    assert K.filled(form, title="Roof") == {"csrf_token": "s3cret", "title": "Roof", "remember": "1", "color_id": "b", "owner": "0", "text": "two\nlines"}


def test_a_window_says_that_it_is_one_and_goes_where_it_is_told():
    asked = []

    def server(request: httpx.Request) -> httpx.Response:
        asked.append((request.method, str(request.url.query.decode()), request.headers.get("x-requested-with"), request.content.decode()))
        return httpx.Response(200, text=PAGE, headers={"X-Ajax-Redirect": "/?controller=BoardViewController"} if request.method == "POST" else {})
    c = K.Client("http://x")
    c.http = httpx.Client(base_url="http://x", transport=httpx.MockTransport(server))
    c.sends(K.link("TaskCreationController", "show", project_id=3), "action=save", title="O'Brien & sons")
    assert [(m, x) for m, _, x, _ in asked] == [("GET", "XMLHttpRequest"), ("POST", "XMLHttpRequest"), ("GET", None)]
    assert asked[0][1] == "controller=TaskCreationController&action=show&project_id=3" and "csrf_token=s3cret" in asked[1][3] and "title=O%27Brien+%26+sons" in asked[1][3] and asked[2][1] == "controller=BoardViewController"
    c.sends("/", "no such form")
    assert len(asked) == 4


def test_people_and_teams():
    assert len(K.people(5)) == 12 and [vars(p) for p in K.people(5)] == [vars(p) for p in K.people(5)] and json.dumps([vars(p) for p in K.people(5)])
    within = [n for lead, work, look in K.TEAMS.values() for n in (lead, *work, *look)]
    assert 11 not in within and max(map(within.count, within)) == 2 and len(K.BENIGN) == 12
    p = K.Person(0, "A B", "a", "a@x", "p", leads=[1], looks=[2], tasks={"1": [4], "2": [5]})
    assert {K._one(p, random.Random(n)) for n in range(20)} == {(1, 4), (2, 5)} and {K._one(p, random.Random(n), True) for n in range(20)} == {(1, 4)}
