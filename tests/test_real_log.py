"""The reader of real logs (tools/real_log_eval.py), on a log made up for it."""

import gzip
import json
import zipfile
from pathlib import Path

import pytest

from adf.features.second import SecondExtractor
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
        z.writestr("access.log", _line("198.51.100.1", "10:00:00", "GET / HTTP/1.1", day="22") + _line("198.51.100.3", "10:00:00", "GET /a?file=../../b%3Cscript%3E HTTP/1.1") + _line("198.51.100.3", "10:00:01", "GET /a?file=../..//c HTTP/1.1")
                   + _line("203.0.113.9", "10:00:02", "GET /index.php?KEY=Az9/../img/a.gif HTTP/1.1"))          # an old browser and a broken link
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


def test_a_log_in_several_files_and_the_labels_of_its_makers(tmp_path):
    rules = """
- {id: a, ground_truth_label: sql, sensitivity: moderate, filter: ["UNION%"]}
- {id: b, ground_truth_label: scan, sensitivity: moderate, filter: ["code: 404", "Go-http-client"]}
- {id: c, ground_truth_label: everybody, sensitivity: strict, filter: ["%GET%"]}
"""
    inject = "GET /list?id=1%27%20UNION%20SELECT%201,2--%20- HTTP/1.1"
    at = tmp_path / "site.zip"
    with zipfile.ZipFile(at, "w") as z:
        z.writestr("site/log/web-access.log", _line("198.51.100.1", "10:00:00", "GET /last HTTP/1.1", day="25"))
        z.writestr("site/log/web-access.log.1", _line("198.51.100.1", "10:00:00", inject, day="24"))
        z.writestr("site/log/web-access.log.10.gz", gzip.compress(_line("198.51.100.1", "10:00:00", "GET /first HTTP/1.1", day="21").encode()))
        z.writestr("site/log/web-access.log.2.gz", gzip.compress(_line("198.51.100.9", "10:00:00", "GET /x HTTP/1.1", 404, "Go-http-client/1.1", day="23").encode()))
        z.writestr("site/log/auth.log", "somebody signed in\n")
        z.writestr("site/ground-truth/site.yaml", rules)
    assert [n.rsplit("/", 1)[1] for n in real.pages_of(at)] == ["web-access.log.10.gz", "web-access.log.2.gz", "web-access.log.1", "web-access.log"], "the oldest first, and nothing but access logs"
    assert real.listen(at, 0, 1, "first", 1)["count"]["lines"] == 1
    got = real.listen(at, 0, 1, "rest", 1)
    signs = got["signs"]
    assert got["count"]["lines"] == 3 and signs["sql", "lines"] == signs["sql", "an injection for the second detector"] == 1 and signs["their label: sql", "second"] == 1
    assert signs["scan", "lines"] == 1 and signs["their label: scan", "second"] == 0 and not signs["everybody", "lines"]


def test_what_a_line_must_hold_for_a_label():
    rules = [("scan", ["code: 404", "python"]), ("shell", ["cmd="])]
    assert real.labels_of(rules, "a", "GET /?CMD=id HTTP/1.1", 404, "-", "Python-urllib/3.9") == {"scan", "shell"} and real.labels_of(rules, "a", "GET /404 HTTP/1.1", 200, "-", "python") == set()


def test_several_sites_of_one_server(tmp_path):
    ask = lambda n: f"GET /page{n} HTTP/1.1"
    at = tmp_path / "sites.zip"
    with zipfile.ZipFile(at, "w") as z:
        z.writestr("y/home/b/logs/b.access_log", _line("198.51.100.1", "10:00:00", ask(1), day="21"))
        z.writestr("y/home/a/logs/a.access_log", _line("198.51.100.1", "10:09:00", ask(5), day="23"))
        z.writestr("y/home/a/logs/a.access_log.2025_01_22.01", _line("198.51.100.1", "10:00:00", ask(4), day="22"))
        z.writestr("y/home/a/logs/a.access_log.2025_01_22", _line("198.51.100.1", "10:00:00", ask(2), day="21") + _line("198.51.100.1", "10:01:00", ask(3), day="22"))
        z.writestr("y/home/a/logs/a.error_log", "no request")
    assert [n.rsplit("/", 1)[1] for n in real.pages_of(at)] == ["a.access_log.2025_01_22", "a.access_log.2025_01_22.01", "a.access_log", "b.access_log"]
    asked = lambda days: [x[2].split()[1] for x in real.lines(at, 0, 1, days)]
    assert asked("first") == ["/page2"] and asked("rest") == ["/page3", "/page4", "/page5", "/page1"], "the day of the first site only, and nothing is lost"
    got = real.listen(at, 0, 1, "rest", 1)
    assert sum(n for (_, what), n in got["visits"].items() if what == "visits") == 3, "a day later, and on another site at the same moment"


def test_two_people_at_one_address_are_two_visitors(tmp_path):
    """A room full of computers at a university: one address and one browser, and the log says who it is."""
    at = tmp_path / "log.txt"
    known = lambda user, clock, asked, status=200: _line("198.51.100.1", clock, asked, status).replace(" - - [", f" - {user} [")
    at.write_text("".join(known(u, f"09:00:0{i}", f"GET /exam/{i} HTTP/1.1", 404) for i, u in enumerate(("4711", "4712", "4713", "4714"))), encoding="utf-8")
    got = real.listen(at, 0, 1, "all", 1)
    assert got["visits"]["a browser", "visits"] == 4 and got["visits"]["a browser", "careful"] == 0 and got["count"]["lines"] == 4
    at.write_text(at.read_text().replace("4712", "4711").replace("4713", "4711"), encoding="utf-8")
    assert real.listen(at, 0, 1, "all", 1)["visits"]["a browser", "careful"] == 1, "and one who goes through three is one"


def test_a_detector_that_moves_nobody_has_to_notice_numbers_gone_through(log, monkeypatch):
    monkeypatch.setattr(real.random.Random, "random", lambda _self: 0.0)         # all who were not moved are asked
    got = real.listen(log, 0, 1, "rest", 1)["heard"]
    ways = ("numbers in the path", "numbers in the query")
    assert sum(got[w, "of"] for w in ways) and all(got[w, k] == got[w, "of"] for w in ways for k in ("second", "careful"))
    monkeypatch.setattr(SecondExtractor, "_numbers_tried", lambda _self: 0)
    assert real.listen(log, 0, 1, "rest", 1)["heard"]["numbers in the path", "careful"] == 0
