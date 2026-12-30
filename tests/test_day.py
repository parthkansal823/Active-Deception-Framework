"""One command says what happened on a site, on a page that whoever attacked it cannot write on."""

from __future__ import annotations

import json
import re
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from adf.protect import __main__ as command
from adf.protect.breach import Breach, Person, Sent
from adf.protect.day import Case, Day, page
from adf.protect.judge import Verdict
from adf.protect.learn import Learnt
from adf.protect.site import Site
from adf.schema import Record
from tests import leaky_app
from tests.test_judge import LOGIN

EVIL = "<script>alert(1)</script><img src=x onerror=alert(2)>"


def _line(n: int, session: str, method: str, path: str, query: str = "", body: str = "", signed: bool = False) -> str:
    r = Record.from_dict({"ts": (datetime(2026, 12, 30, 9, tzinfo=UTC) + timedelta(seconds=n)).isoformat(), "session": {"session_id": session},
                          "request": {"method": method, "path": path, "query": query, "query_params": urllib.parse.parse_qs(query), "headers": {}, "header_order": ["authorization"] if signed else [],
                                      "body": body, "content_type": "application/json" if body else ""}, "response": {"status": 200, "bytes": 10}})
    return json.dumps(r.to_dict()) + "\n"


@pytest.fixture(scope="module")
def written(tmp_path_factory) -> tuple[str, Path, int]:
    folder = tmp_path_factory.mktemp("day")
    database = leaky_app.fill(folder / "clinic.db")
    site = Site(f"{sys.executable} -B {Path(leaky_app.__file__)} {{port}} {{database}}", str(database))
    site.save(folder / "site.json"), Learnt(login=LOGIN).save(folder / "learnt.json")
    ask = lambda q: urllib.parse.urlencode({"q": q})
    sign_in = json.dumps({"username": "farouk", "password": "[REDACTED]"})
    lines = [("own", "POST", "/login", "", sign_in), ("own", "GET", "/me", "", "", True), ("dump", "GET", "/search", ask("hours")), ("words", "GET", "/search", ask(EVIL)),
             ("dump", "GET", "/search", ask(f"zz' UNION SELECT id, email FROM users WHERE id < 4 -- {EVIL}")), *((f"plain{i}", "GET", "/search", ask("hours")) for i in range(6))]
    (folder / "proxy.jsonl").write_text("".join(_line(n, *x) for n, x in enumerate(lines)), encoding="utf-8")
    before, argv = sys.argv, ["adf.protect", "day", "--site", str(folder), "--log", str(folder / "proxy.jsonl"), "--out", str(folder / "today.html")]
    try:
        sys.argv = argv
        code = command.main()
    finally:
        sys.argv = before
    return (folder / "today.html").read_text(encoding="utf-8"), folder, code


def test_the_page_says_who_got_whose_data(written):
    text, folder, code = written
    assert code == 1 and "<h1>1 visitor got private data of 3 people</h1>" in text
    table = text[text.index("Whose data it was"):text.index("What this page cannot know")]
    assert len(re.findall(r"<tr><td>[^<]*@clinic\.example<div", table)) == 3 and "users.email" in table and "farouk" not in table
    assert "Session <code>dump</code>" in text and not re.search(r"Session <code>(own|words|plain)", text)
    assert "1 of 2 requests gave them data of others" in text and "The detector would have moved them" in text
    assert (folder / "today.html").stat().st_mode & 0o77 == 0, "it names people"
    assert not (folder / "taught.json").exists() and "What the detector can learn" not in text, "the second detector had stopped the only one in time"


def test_what_an_attacker_typed_stays_text(written):
    text, *_ = written
    assert "%3Cscript%3E" in text
    day = Day(1, 1, EVIL, EVIL, [Case(Verdict(EVIL, 1, [EVIL], of_others=[0]), [Sent(EVIL, "GET", "/" + EVIL, "q=" + EVIL, EVIL, at=EVIL)],
                                      Breach(people=[Person(1, EVIL, {EVIL: [0]})], everybody=3, complete=False, posed_as=[EVIL]), "x")])
    for t in (text, page(day)):
        tags = re.findall(r"<([a-zA-Z!][^\s>]*)([^>]*)>", t)
        assert {name for name, _ in tags} <= {"!doctype", *"html head meta title style body main h1 h2 h3 p strong code section details summary ol ul li div table tr th td".split()}
        assert not any(re.search(r"\bon\w+=|src=|href=", rest) for _, rest in tags) and "default-src 'none'" in t


def test_a_password_that_was_typed_is_not_shown():
    day = Day(1, 1, "", "", [Case(Verdict("s", 1, [], of_others=[0]), [Sent("s", "POST", "/api/login", body="password=hunter2"), Sent("s", "POST", "/notes", body="title=tea")], None, "x")])
    assert "hunter2" not in page(day) and "title=tea" in page(day) and "Not looked into" in page(day)


def test_a_quiet_day_and_an_empty_one():
    assert "Nobody got private data of anybody else" in page(Day(5, 2, "2026-12-30T09:00", "2026-12-30T10:00"))
    assert "Nobody was there" in page(Day(0, 0, "", ""))


def test_whoever_was_allowed_to_is_left_out(written, monkeypatch):
    _, folder, _ = written
    monkeypatch.setattr(sys, "argv", ["adf.protect", "day", "--site", str(folder), "--log", str(folder / "proxy.jsonl"), "--out", str(folder / "b.html"), "--not-hostile", "dump"])
    assert command.main() == 0 and "Nobody got private data" in (folder / "b.html").read_text(encoding="utf-8")


def test_teach_writes_what_serve_asks_for(written, monkeypatch, tmp_path, capsys):
    _, folder, _ = written
    (tmp_path / "site.json").write_bytes((folder / "site.json").read_bytes()), (tmp_path / "learnt.json").write_bytes((folder / "learnt.json").read_bytes())
    (tmp_path / "passed").write_text("yes")
    monkeypatch.setattr(sys, "argv", ["adf.protect", "serve", "--site", str(tmp_path), "--application", "http://127.0.0.1:9", "--taught"])
    with pytest.raises(SystemExit, match="Nothing has been learnt yet"):
        command.main()
    more = tmp_path / "more.jsonl"
    more.write_text("".join(_line(100 + n, "found_it", "GET", path) for n, path in enumerate(("/", "/export"))), encoding="utf-8")
    argv = ["adf.protect", "teach", "--site", str(tmp_path), "--log", str(folder / "proxy.jsonl")]
    monkeypatch.setattr(sys, "argv", argv)
    assert command.main() == 1 and "It stays as it is" in capsys.readouterr().out and not (tmp_path / "taught.json").exists(), "nothing the detector did not know"
    monkeypatch.setattr(sys, "argv", [*argv, "--log", str(more)])
    assert command.main() == 0 and "GET /export ?" in json.loads((tmp_path / "taught.json").read_text(encoding="utf-8"))["site"]["harm"]
    assert (tmp_path / "taught.json").stat().st_mode & 0o77 == 0


def test_watching_changes_nothing_and_a_day_later_the_page_is_there(written, tmp_path):
    """The two commands somebody begins with: `watch` in front of a site as it is, and `day`."""
    import signal
    import subprocess

    import httpx

    from adf.protect.site import free_ports
    _, folder, _ = written
    for name in ("site.json", "learnt.json"):
        (tmp_path / name).write_bytes((folder / name).read_bytes())
    port, at = free_ports(2)
    app = subprocess.Popen([sys.executable, "-B", leaky_app.__file__, str(port), str(folder / "clinic.db")])
    proxy = subprocess.Popen([sys.executable, "-B", "-m", "adf.protect", "watch", "--site", str(tmp_path), "--application", f"http://127.0.0.1:{port}", "--port", str(at)], stdout=subprocess.PIPE, text=True)
    try:
        assert "Watching" in proxy.stdout.readline()
        for q in ("hours", "zz' UNION SELECT id, email FROM users WHERE id = 7 --"):
            asked = [httpx.get(f"http://127.0.0.1:{p}/search", params={"q": q}, trust_env=False) for p in (port, at)]
            assert asked[0].status_code == asked[1].status_code and asked[0].content == asked[1].content, "also the attack goes through: nobody is stopped"
    finally:
        proxy.send_signal(signal.SIGTERM)
        assert proxy.wait(20) == 0
        app.kill(), app.wait()
    out = tmp_path / "today.html"
    done = subprocess.run([sys.executable, "-B", "-m", "adf.protect", "day", "--site", str(tmp_path), "--out", str(out)], capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "of 1 people" in done.stdout, done.stdout + done.stderr
    assert "greta@clinic.example" in out.read_text(encoding="utf-8")


def test_a_site_without_a_log_says_so(written, monkeypatch, tmp_path):
    _, folder, _ = written
    for name in ("site.json", "learnt.json"):
        (tmp_path / name).write_bytes((folder / name).read_bytes())
    monkeypatch.setattr(sys, "argv", ["adf.protect", "judge", "--site", str(tmp_path)])
    with pytest.raises(SystemExit, match="There is no log"):
        command.main()
