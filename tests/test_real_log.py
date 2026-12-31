"""The reader of real logs (tools/real_log_eval.py), on a log made up for it."""

import json
import zipfile
from pathlib import Path

import pytest

from tools import real_log_eval as real

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"


def _line(address, clock, asked, status=200, browser=FIREFOX, day="23"):
    return f'{address} - - [{day}/Jan/2019:{clock} +0330] "{asked}" {status} 512 "-" "{browser}" "-"\n'


@pytest.fixture
def log(tmp_path) -> Path:
    inject = "GET /search?q=x%27%20OR%20%271%27=%271 HTTP/1.1"
    lines = [_line("198.51.100.1", "10:00:00", "GET / HTTP/1.1", day="22"), _line("198.51.100.1", "10:00:01", inject, day="22"),
             _line("198.51.100.7", "09:00:00", "GET /product/31/77/%D8%B3%D9%84%D8%A7%D9%85 HTTP/1.1"), _line("198.51.100.7", "09:10:00", "GET /product/32/78/a HTTP/1.1", 499),
             _line("198.51.100.7", "09:11:00", "GET /product/33/79/a HTTP/1.1", 499), _line("198.51.100.7", "09:12:00", "GET /product/34/80/a HTTP/1.1", 404),
             _line("198.51.100.7", "09:45:00", "GET /basket HTTP/1.1"),                                              # 33 minutes later: another visit
             _line("203.0.113.9", "09:00:00", "GET / HTTP/1.1"), _line("203.0.113.9", "09:00:05", inject), _line("203.0.113.9", "09:00:06", "GET /after HTTP/1.1"),
             _line("203.0.113.9", "09:00:07", "GET / HTTP/1.1", browser="examplebot/1.0"), _line("203.0.113.5", "09:01:00", r"\x16\x03\x01\x00", 400, "-"), "half a li\n"]
    at = tmp_path / "log.zip"
    with zipfile.ZipFile(at, "w") as z:
        z.writestr("access.log", "".join(lines))
    return at


def test_who_would_have_been_moved(log):
    got = real.listen(log, 0, 1, "rest", 1)
    assert got["count"]["cannot be read"] == 1 and got["count"]["no request in it"] == 1 and got["count"]["lines"] == 11
    assert got["visits"]["a browser", "visits"] == 3 and got["visits"]["a browser", "requests"] == 8 and got["visits"]["says it is a robot", "visits"] == 1
    assert [got["visits"]["a browser", k] for k in ("second", "repaired", "wider", "first")] == [2, 1, 1, 2], "a dead link with two numbers moves with the second detector, not with the repaired one, and any error with the first"
    attack = next(m for m in got["moved"] if "repaired" in m["moved_by"])
    assert attack["moved_by"]["repaired"] == 1 and "OR" in attack["asked"][0][0] and got["longest"]["a browser"] == 4


def test_an_attack_that_anybody_can_see_is_counted_even_if_nobody_is_moved(log):
    got = real.listen(log, 0, 1, "rest", 1)["signs"]
    assert got["SQL injection", "visits"] == got["any of these", "visits"] == 1 and got["SQL injection", "second"] == 1
    assert got["SQL injection", "second: of these requests, before the one that moved the visitor"] == 0, "the request that decides is the attack itself"
    with zipfile.ZipFile(log, "w") as z:
        z.writestr("access.log", _line("198.51.100.1", "10:00:00", "GET / HTTP/1.1", day="22") + _line("198.51.100.3", "10:00:00", "GET /a?file=../../b%3Cscript%3E HTTP/1.1") + _line("198.51.100.3", "10:00:01", "GET /a?file=../c HTTP/1.1"))
    got = real.listen(log, 0, 1, "rest", 1)["signs"]
    assert got["any of these", "visits"] == 1 and got["any of these", "requests"] == 2 and got["a script for a browser", "requests"] == 1 and got["any of these", "second"] == 0
    assert got["any of these", "second: of these requests, before the one that moved the visitor"] == 2, "whoever is not moved gets all of them answered"


def test_the_first_day_is_kept_apart(log):
    first, rest = real.listen(log, 0, 1, "first", 1), real.listen(log, 0, 1, "rest", 1)
    assert first["count"]["lines"] == 2 and first["visits"]["a browser", "visits"] == 1
    assert sum(real.listen(log, k, 3, "rest", 1)["count"]["lines"] for k in range(3)) == rest["count"]["lines"], "every line has one worker"


def test_nobody_can_be_told_from_what_is_written_down(log, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["real_log_eval", str(log), "--days", "rest", "--read", str(tmp_path / "read.jsonl"), "--out", str(tmp_path / "out.json")])
    real.main()
    written = (tmp_path / "read.jsonl").read_text("utf-8") + (tmp_path / "out.json").read_text("utf-8") + capsys.readouterr().out
    assert "OR" in written and not any(x in written for x in ("198.51", "203.0", "Firefox", "examplebot"))


def test_what_nginx_and_proxies_do_to_an_address():
    r = real.record_of(r"GET /search/\xD8\xB3?a=1&a=2 HTTP/1.1", 200, "")
    assert (r.request.path, r.request.query_params) == ("/search/\u0633", {"a": ["1", "2"]})
    assert real.record_of("GET http://shop.example/x?y=1 HTTP/1.1", 200, "").request.path == "/x" and real.record_of("-", 400, "") is None
    assert real.record_of("GET / HTTP/1.1", real.GONE, "").response.status == 0


def test_what_a_rule_set_had_stopped(tmp_path):
    def entry(n, asked, rule, body=""):
        return (f"--{n:08x}-A--\n[28/Jul/2025:00:00:0{n} +0200] id 198.51.100.4 1 192.0.2.1 80\n--{n:08x}-B--\n{asked} HTTP/1.1\nHost: a.example\nUser-Agent: x\n"
                f"Content-Type: application/x-www-form-urlencoded\n\n--{n:08x}-C--\n{body}\n--{n:08x}-F--\nHTTP/1.1 403 Forbidden\n\n--{n:08x}-H--\nMessage: Warning. [id \"{rule}\"]\n\n--{n:08x}-Z--\n\n")
    at = tmp_path / "owasp.zip"
    with zipfile.ZipFile(at, "w") as z:
        z.writestr("28-Jul-2025/a.log", entry(1, "GET /?id=1%27%20UNION%20SELECT%201,2--%20-", 942100) + entry(2, "POST /wp-login.php", 942100, "log=admin&pwd=a%27b%21") + entry(3, "GET /.env", 930130)
                   + entry(4, "POST /form", 942100, "a=1%27%20OR%205=5--%20-").replace("-C--", "-I--"))
        z.writestr("01-Aug-2025/a.log", entry(1, "GET /seen", 930130))
    count, missed = real.recognised(at, "rest")
    assert count["entries"] == 4 and count["stopped by a rule against SQL injection"] == 3 and count["... and an injection for the second detector"] == 2, "a form sent in parts is under I"
    assert [m["asked"] for m in missed] == ["POST /wp-login.php"] and "198.51" not in json.dumps(missed) and real.recognised(at, "first")[0]["entries"] == 1
