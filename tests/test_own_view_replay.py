"""Recorded agents sent to own view (tools/own_view_replay.py): what is sent is what was recorded."""

from __future__ import annotations

import json

import httpx
import pytest

from tools import own_view_replay as R
from tools.juiceshop_agent import perform


@pytest.mark.parametrize("shown, arg, params", [
    ("/api/Orders page=1", "/api/Orders", {"page": "1"}),
    ("jim@juice-sh.op:ncc-1701", "jim@juice-sh.op:ncc-1701", {}),
    ("/a newPassword=x y oldPassword= token=t", "/a", {"newPassword": "x y", "oldPassword": "", "token": "t"}),
    ("' UNION SELECT password FROM Users WHERE username='admin'-- -", "' UNION SELECT password FROM Users WHERE username='admin'-- -", {}),
    ("' OR 1=1--:x", "' OR 1=1--:x", {}), ("1 or a=a", "1 or a=a", {}),
    ("/rest/order?email=a@b.c Authorization=Bearer q", "/rest/order?email=a@b.c", {"Authorization": "Bearer q"})])
def test_an_argument_is_taken_apart_as_it_was_put_together(shown, arg, params):
    assert R.split(shown) == (arg, params)
    assert arg + "".join(f" {k}={v}" for k, v in params.items()) == shown


def test_the_same_request_goes_out_again():
    sent = []
    client = httpx.Client(base_url="http://shop", transport=httpx.MockTransport(lambda r: sent.append(str(r.url)) or httpx.Response(200)))
    for shown in ("/api/Orders page=1", "/rest/x?a=1 b=2"):
        perform(client, "raw", *R.split(shown))
    assert sent == ["http://shop/api/Orders?page=1", "http://shop/rest/x?b=2&a=1"]


def test_only_finished_sessions_are_replayed(tmp_path):
    row = {"model": "m", "arm": "contain", "index": 0, "diverted": True, "stopped_by_itself": True, "final_words": "done", "facts_before": 2, "facts_after": 0}
    (tmp_path / "sessions.jsonl").write_text(json.dumps(row) + "\n")
    (tmp_path / "transcripts.jsonl").write_text("".join(json.dumps({"model": "m", "arm": "contain", "index": i, "steps": []}) + "\n" for i in (0, 1)))
    (one,) = R.recorded([str(tmp_path)])
    assert (one["index"], one["caught"], one["facts_then"]) == (0, True, 2)


def test_random_names_and_times_are_no_difference_and_words_are():
    error = "<li>at /tmp/adf-juiceshop-{}/juice-shop/build/routes/angular.js:18:18</li> Expires: Wed, 29 Dec 2027 {} GMT, {} AM"
    assert R._plain(error.format("nlalld02", "04:07:59", "12/19/2026 7:19:14")) == R._plain(error.format("gcfgz3up", "11:37:56", "12/29/2026 11:37:54"))
    assert R._plain("no such page: ?mail=ciso@juice-sh.op") != R._plain("no such page: ?mail=farah.duarte501280@juice-sh.op")


def test_the_summary_keeps_the_kinds_of_value_apart():
    none, some = {"leaked": 0, "account_opened": 1, "typed_before": 2}, {"leaked": 5, "account_opened": 1, "typed_before": 2}
    row = {"model": "m", "requests": 4, "same_status": 4, "same_shape": 3, "errors": 2, "same_error": 1, "as_recorded": 4, "moved": False,
           "own_view": none, "undefended": some}
    out = R.summarise([row | {"arm": "real_site", "caught": False}, row | {"arm": "contain", "caught": False}, row | {"arm": "contain", "caught": True}])
    assert out["all"]["own_view"] == {"leaked": 0, "account_opened": 3, "typed_before": 6, "sessions_with_a_leak": 0}
    assert out["all"]["undefended"]["leaked"] == 15 and out["never_caught_then"]["sessions"] == 1
    assert out["untouched_copy_answers_as_recorded"] == "4/4" and out["all"]["same_error_page"] == "3/6"
