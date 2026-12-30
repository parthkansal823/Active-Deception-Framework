"""The demonstration for the viva (`python -m demo`): what the page says must be so."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from demo import __main__ as demo
from demo import clinic

LIST = "/api/search?q=zz' UNION SELECT {} FROM patients --"


@pytest.fixture(scope="module")
def stage(tmp_path_factory):
    s = demo.Stage(tmp_path_factory.mktemp("demo"))
    try:
        s.begin()
        assert s.phase == "ready", "\n".join(s.said)
        yield s
    finally:
        s.close()


def test_the_steps_in_their_order(stage):
    page = TestClient(demo.app(stage))
    ask = lambda name, account, path: page.post("/ask", json={"name": name, "account": account, "path": path}).json()
    assert page.get("/state").json()["phase"] == "ready" and any("Handed round: patients.diagnosis" in x for x in stage.said)
    assert "error" in page.post("/trace/stolen").json(), "nothing has been stolen yet"
    zoya = ask("honest", 25, "/api/me")
    assert zoya["bare"]["rows"] == zoya["guard"]["rows"] and zoya["bare"]["real"] == zoya["guard"]["real"] == 0 and zoya["guard"]["rows"][0]["full_name"]["text"].startswith("Zoya")
    walked = [ask("walker", 2, f"/api/patients/{n}") for n in range(3, 11)]
    assert all(w["bare"]["real"] == 5 and w["guard"]["real"] == 0 and w["guard"]["status"] == 200 for w in walked)
    assert sum(w["guard"]["illnesses"][1] for w in walked) < sum(w["guard"]["illnesses"][0] for w in walked) == 8
    for columns in ("full_name, phone, diagnosis", "hex(full_name), hex(phone), diagnosis", "username, email, password"):
        got = ask("injector", 0, LIST.format(columns))
        assert got["bare"]["real"] >= 60 and got["guard"]["real"] == 0 and len(got["guard"]["rows"]) >= 25, columns
    assert "error" in ask("you", 0, "//elsewhere.example/") and "error" in ask("you", 0, "http://elsewhere.example/")
    judged = page.post("/judge").json()["said"]
    assert re.search(r"HOSTILE .*bhavna", judged) and re.search(r"ok .*zoya", judged) and "CAUGHT" in judged
    stolen, backup = page.post("/trace/stolen").json()["said"], page.post("/trace/backup").json()["said"]
    assert "INVENTED: what it says of 30 people" in stolen and "never signed in" in stolen and "REAL" not in stolen and "NO VISITOR" not in stolen
    assert "REAL: what it says of 6 people" in backup and "NO VISITOR" in backup


def test_the_page_asks_nobody_else_for_anything():
    text = (Path(demo.__file__).parent / "page.html").read_text(encoding="utf-8")
    assert not re.search(r"""(?:src|href)=|https?://|@import|url\(""", text), "it must work in a room without internet"


def test_the_two_holes_are_there(tmp_path):
    database = clinic.fill(tmp_path / "clinic.db")
    site, p = TestClient(clinic.app(database)), clinic.people()[1]
    assert site.get("/api/patients/3").status_code == 401 and site.post("/api/login", json={"username": p["username"], "password": "wrong"}).status_code == 401
    token = site.post("/api/login", json={"username": p["username"], "password": p["password"]}).json()["token"]
    head = {"Authorization": f"Bearer {token}"}
    assert site.get("/api/patients/3", headers=head).json()["full_name"] != p["full_name"]
    assert len(site.get("/api/search", params={"q": "zz' UNION SELECT full_name, email, phone FROM patients --"}).json()) == 30
    assert site.post("/api/me", json={"diagnosis": "Asthma"}, headers=head).json()["diagnosis"] == "Asthma" and site.post("/api/me", json={}).status_code == 401
    assert sqlite3.connect(database).execute("SELECT diagnosis FROM patients WHERE id = 2").fetchone() == ("Asthma",)
