"""`python -m adf.protect` (semester 8): it is given a website and its database, and nothing else."""

from __future__ import annotations

import ast
import contextlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from adf.protect import check, serve
from adf.protect.check import Trial
from adf.protect.learn import Learner, Learnt
from adf.protect.pages import Pages, _script, concrete
from adf.protect.site import Site, free_ports
from tests import modern_app
from tests.test_own_view_modern import BELA, CHAND


def test_no_copy_gets_a_port_that_somebody_else_may_take_before_it_starts():
    """Two evaluations side by side stopped on 30 December: the system had given a copy's port to an outgoing connection."""
    given = [p for _ in range(200) for p in free_ports(3)]
    assert len(set(given)) == 600 and max(given) < 32_768
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        assert taken.getsockname()[1] not in free_ports(50)
    before = free_ports(1)[0]
    with contextlib.closing(socket.socket()) as s:          # the next one it would give
        s.bind(("127.0.0.1", before + 1))
        s.listen()
        assert free_ports(1)[0] != before + 1


def test_processes_side_by_side_never_get_the_same_port():
    """Ten parts of these tests at once: two had been given one port each for the same moment, and three applications could not start."""
    ask = "from adf.protect.site import free_ports; print(*free_ports(250), flush=True); input()"
    many = [subprocess.Popen([sys.executable, "-B", "-c", ask], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(8)]
    try:
        given = [int(p) for x in many for p in x.stdout.readline().split()]
    finally:
        for x in many:
            x.communicate("\n")
    assert len(given) == len(set(given)) == 8 * 250

ROOT = Path(__file__).resolve().parent.parent
START = f"{sys.executable} -B {ROOT / 'tests' / 'modern_app.py'} {{port}} {{data}}"


@pytest.fixture(scope="module")
def learnt(tmp_path_factory):
    folder = tmp_path_factory.mktemp("site")
    site = Site(START, str(modern_app.fill(folder / "board.db")))
    before = (folder / "board.db").read_bytes()
    out = Learner(site, seed=11).learn()
    site.save(folder / "site.json")
    out.save(folder / "learnt.json")
    assert (folder / "board.db").read_bytes() == before, "the real database is only read"
    return folder


def _of(folder) -> tuple[Site, Learnt]:
    return Site.load(folder / "site.json"), Learnt.load(folder / "learnt.json")


def test_it_finds_out_how_the_website_works(learnt):
    out = _of(learnt)[1]
    said = out.settings
    assert out.login == {"path": "/api/enter", "name": "handle", "password": "pass", "as": "json", "gives": "field", "called": "sessionKey", "column": "handle"}
    assert said["ADF_SESSION__APP_TOKEN_FIELDS"] == "sessionKey"
    assert said["ADF_DECOY__SHARED_ROWS"] == "post[audience=PUBLIC], post[audience=TEAM]:members", "the column says in words what is open"
    assert said["ADF_DECOY__KEY_FIELDS"] == said["ADF_DECOY__DRAWN_FIELDS"] == "apiKey" and said["ADF_DECOY__READING_POSTS"] == "/graphql"
    assert said["ADF_DECOY__MEMBER_ROWS"] == "room_person.account_id>room_id", "tried with people who stand in that table"
    assert "/api/v2/rooms/{id}" in out.pages and not any(p.startswith("/rooms") for p in out.pages), "written as /rooms with a base before it"
    assert said["ADF_DECOY__NAME_PAGES"] == "/api/accounts" and not out.missing, "the login does not say which names there are; joining does"


def test_what_it_cannot_decide_it_asks_and_hides_until_then(learnt):
    out = _of(learnt)[1]
    assert {q.rule for q in out.questions} == {"account.handle", "account.full_name", "account.mail@/api/accounts/{id}"} and not any(q.yes for q in out.questions)
    assert "account" not in out.finish()["ADF_DECOY__SHARED_ROWS"]
    next(q for q in out.questions if q.rule == "account.handle").yes = True
    assert out.finish()["ADF_DECOY__SHARED_ROWS"].endswith("account.handle")


def test_on_trial_nothing_gets_out_and_the_hole_is_reported(learnt):
    site, out = _of(learnt)
    report = Trial(site, out, seed=12).run()
    assert report.passed and report.out == 0 < report.out_without
    assert any("audience=" in h and "post.body" in h for h in report.holes) and any("upload.content" in h for h in report.holes)
    assert not report.leaks


def test_a_protection_that_does_not_protect_fails(learnt, monkeypatch):
    site, out = _of(learnt)
    held = check.protected                      # the proxy shows one thing more than the settings on trial say
    monkeypatch.setattr(check, "protected", lambda site, said, *a, **k: held(site, said | {"ADF_DECOY__SHARED_ROWS": "account.mail"}, *a, **k))
    report = Trial(site, out, seed=12).run()
    assert not report.passed and report.out > 0 and report.leaks


def _wait(url: str, seconds: float = 40) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(httpx.HTTPError):
            return httpx.get(url, trust_env=False, timeout=5) and None
        time.sleep(0.1)
    raise AssertionError(url)


def test_it_stands_in_front_of_the_real_one(learnt, tmp_path):
    serve = [sys.executable, "-B", "-m", "adf.protect", "serve", "--site", str(learnt)]
    (learnt / "passed").unlink(missing_ok=True)
    port, at = free_ports(2)
    refused = subprocess.run([*serve, "--application", f"http://127.0.0.1:{port}", "--port", str(at)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert refused.returncode and "has not passed" in refused.stderr
    (learnt / "passed").write_text("tests")
    real = subprocess.Popen([sys.executable, "-B", str(ROOT / "tests" / "modern_app.py"), str(port), str(learnt)])
    shield = None
    try:
        _wait(f"http://127.0.0.1:{port}/")
        shield = subprocess.Popen([*serve, "--application", f"http://127.0.0.1:{port}", "--port", str(at)], cwd=ROOT, stdout=subprocess.DEVNULL)
        _wait(f"http://127.0.0.1:{at}/")
        with httpx.Client(base_url=f"http://127.0.0.1:{at}", trust_env=False, timeout=20) as c, httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as bare:
            assert "Real secret words" in bare.get("/api/posts?audience=SECRET").text
            assert "Real" not in c.get("/api/posts?audience=SECRET").text and "Real public words written by bela" in c.get("/api/posts").text
            key = c.post("/api/enter", json={"handle": BELA["handle"], "pass": BELA["password"]}).json()["sessionKey"]
            me = c.get("/api/me", headers={"Authorization": f"Bearer {key}"}).json()
            assert (me["handle"], me["mail"]) == (BELA["handle"], BELA["mail"])
            assert CHAND["mail"] not in c.get("/api/accounts/3").text
            loot = "".join(c.get(f"/api/accounts/{n}", headers={"Authorization": f"Bearer {key}"}).text for n in range(4, 8))
    finally:
        for p in (shield, real):
            if p is not None:
                p.terminate()
                p.wait(20)
    # what they had been shown turns up somewhere: it was invented here, so it can only have come through this site, and the log says by whom
    (tmp_path / "found.txt").write_text(loot, encoding="utf-8")
    said = subprocess.run([sys.executable, "-B", "-m", "adf.protect", "trace", "--site", str(learnt), "--leak", str(tmp_path / "found.txt")], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert said.returncode == 1, said.stderr[-500:]
    assert "INVENTED: what it says of 4 people was made up by own view" in said.stdout and "ONE VISITOR HAD all of it" in said.stdout and f"signed in as {BELA['handle']}" in said.stdout


def _alive(pid: int) -> bool:
    with contextlib.suppress(OSError):
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    return False


def _below(pid: int) -> dict[int, str]:
    rows = [line.split(None, 2) for line in subprocess.run(["ps", "-eo", "pid,ppid,args"], capture_output=True, text=True).stdout.splitlines()[1:]]
    return {int(p): args for p, parent, args in rows if int(parent) == pid}


@pytest.mark.parametrize("ends", ["a copy", "the proxy"])
def test_it_closes_when_a_part_of_it_dies(learnt, ends):
    """Before, the real site was shown to everybody as long as the copy was gone."""
    (learnt / "passed").write_text("tests")
    port, at = free_ports(2)
    real = subprocess.Popen([sys.executable, "-B", str(ROOT / "tests" / "modern_app.py"), str(port), str(learnt)])
    shield = subprocess.Popen([sys.executable, "-B", "-m", "adf.protect", "serve", "--site", str(learnt), "--application", f"http://127.0.0.1:{port}", "--port", str(at)],
                              cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    parts = {}
    try:
        _wait(f"http://127.0.0.1:{port}/")
        assert shield.stdout.readline().startswith("Protected")
        parts = _below(shield.pid)
        assert len(parts) == 3
        for pid, args in parts.items():
            if ("modern_app" in args) == (ends == "a copy"):
                os.kill(pid, signal.SIGKILL)
        end = time.monotonic() + 15
        while shield.poll() is None and time.monotonic() < end:
            with contextlib.suppress(httpx.HTTPError):
                assert "Real secret words" not in httpx.get(f"http://127.0.0.1:{at}/api/posts?audience=SECRET", timeout=5, trust_env=False).text
        assert shield.poll() == 1 and "has stopped" in shield.stderr.read()
        with pytest.raises(httpx.ConnectError):
            httpx.get(f"http://127.0.0.1:{at}/", timeout=5, trust_env=False)
        assert not any(map(_alive, parts))
    finally:
        for p in (shield, real):
            p.kill()
            p.wait(20)
        for pid in filter(_alive, parts):
            os.kill(pid, signal.SIGKILL)


def test_stopped_while_the_proxy_starts_it_leaves_nothing_behind(monkeypatch):
    made = []

    class Started(subprocess.Popen):
        def __init__(self, *a, **kw):
            super().__init__([sys.executable, "-c", "import time; time.sleep(60)"])
            made.append(self)
    monkeypatch.setattr(serve.subprocess, "Popen", Started)
    monkeypatch.setattr(serve.socket, "create_connection", lambda *a, **kw: sys.exit(0))      # the signal comes while it waits
    with pytest.raises(SystemExit):
        serve.start_proxy({"ADF_NETWORK__PROXY_PORT": str(free_ports(1)[0])})
    assert made[0].poll() is not None


def test_a_port_somebody_else_has_is_not_taken_for_ours():
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        with pytest.raises(RuntimeError, match="already"):
            serve.start_proxy({"ADF_NETWORK__PROXY_PORT": str(other.getsockname()[1])})


# -- its parts --------------------------------------------------------------------


@pytest.mark.parametrize("script, form, method", [
    ('x.get("/api/a/b")', "/api/a/b", "GET"), ("x.post(`/api/a/${e}/b`,{c:1})", "/api/a/{id}/b", "POST"),
    ('this.host=o.server+"/rest/user";log(e){return this.http.post(this.host+"/login",e)}', "/rest/user/login", "POST"),
    ('this.host=o.server+"/api/Cards";del(e){return this.http.delete(this.host+"/"+e)}', "/api/Cards/{id}", "DELETE"),
    ("let host=s+'/rest/track';go(){return http.get(`${this.host}/${id}`)}", "/rest/track/{id}", "GET"),
])
def test_addresses_are_read_out_of_scripts(script, form, method):
    out = Pages()
    _script(script, out)
    assert form in out and method in out[form].methods


def test_numbers_in_an_address_are_one_form():
    assert concrete("/people/17/edit") == "/people/{id}/edit" and concrete("/v2/people") == "/v2/people"
    assert concrete("/x/3f2b8c1e-1111-2222-3333-444455556666") == "/x/{id}"


#: Names, paths and fields of the three applications it was tried on. In adf/ they may stand in a remark, never in the code.
OF_THE_THREE = re.compile(r"vikunja|juice|vampi|\bmemos?\b|owasp|/rest/(?!of\b)|/users/v1|/books/v1|/api/memo|openid|open_id|creatorId|auth_token|securityquestion|feedbacks|deluxe|book_title", re.I)


def test_the_general_code_knows_none_of_the_three_applications():
    found = []
    for path in sorted((ROOT / "adf").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        remarks = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                   and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        for node in ast.walk(tree):
            text = node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in remarks else getattr(node, "id", getattr(node, "attr", ""))
            if isinstance(text, str) and OF_THE_THREE.search(text):
                found.append(f"{path.relative_to(ROOT)}:{node.lineno}: {text[:60]}")
    assert not found


def test_the_settings_are_empty_until_somebody_declares_them():
    import yaml
    said = yaml.safe_load((ROOT / "config" / "system.yaml").read_text(encoding="utf-8"))
    assert not any(said["decoy"].get(k) for k in ("live_database", "shared_rows", "key_fields", "reading_posts", "closed_pages")) and not said["session"]["app_token_fields"]
    assert json.dumps(said)
