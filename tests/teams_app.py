"""A small site whose things belong to teams and not to people, and have random identifiers instead of numbers. What Homebox taught us on 2026-12-31 (docs/SEM8_PLAN.md).

    python -B tests/teams_app.py PORT DATABASE [right]
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import random
import secrets
import sqlite3
import sys
import uuid
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

NAMES = ["asha", "bilal", "chandra", "dolma", "elias", "fatima", "gopal", "hema"]
#: Who works together: nobody of one team is in another.
TEAMS = {"harbour": [0, 1, 2], "orchard": [3, 4], "lantern": [5, 6], "granite": [7]}
SCHEMA = """
CREATE TABLE people (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, joined_at TEXT, role TEXT NOT NULL);
CREATE TABLE signed_in (id TEXT PRIMARY KEY, person_id TEXT NOT NULL REFERENCES people(id), token BLOB NOT NULL, since TEXT, may TEXT);
CREATE TABLE teams (id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE people_teams (person_id TEXT NOT NULL REFERENCES people(id), team_id TEXT NOT NULL REFERENCES teams(id), PRIMARY KEY (person_id, team_id));
CREATE TABLE tasks (id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES teams(id), title TEXT NOT NULL, note TEXT, cost REAL);
CREATE TABLE remarks (id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(id), words TEXT NOT NULL);
CREATE TABLE invitations (id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES teams(id), code_hash BLOB NOT NULL);
CREATE TABLE topics (id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE people_topics (person_id TEXT NOT NULL REFERENCES people(id), topic_id TEXT NOT NULL REFERENCES topics(id), PRIMARY KEY (person_id, topic_id));
CREATE TABLE articles (id TEXT PRIMARY KEY, topic_id TEXT NOT NULL REFERENCES topics(id), headline TEXT NOT NULL, words TEXT);
"""
PAGE = """<html><body><h1>Teams</h1><script>
const way={host:"http://localhost",prefix:"/api/v1"};function to(e){return way.prefix+e}
const c={login(e,p){return http.post({url:to("/session/login"),body:{email:e,password:p}})},me(){return http.get({url:to("/me")})},
tasks(){return http.get({url:to("/tasks")})},task(i){return http.get({url:to(`/tasks/${i}`)})},add(b){return http.post({url:to("/tasks"),body:b})},
remarks(i){return http.get({url:to(`/tasks/${i}/remarks`)})},
topics(){return http.get({url:to("/topics")})},articles(){return http.get({url:to("/articles")})}}
</script></body></html>"""


def person(n: int) -> dict[str, str]:
    return {"id": str(uuid.UUID(int=random.Random(n).getrandbits(128), version=4)), "email": f"{NAMES[n]}{31 + n}@mail.test", "password": f"{NAMES[n].title()}-{7000 + n}"}


def task(team: str, k: int) -> str:
    return str(uuid.UUID(int=random.Random(f"{team} {k}").getrandbits(128), version=4))


def fill(path: Path) -> Path:
    keep = PasswordHasher(time_cost=1, memory_cost=64, parallelism=1)
    with contextlib.closing(sqlite3.connect(path)) as conn:
        conn.executescript(SCHEMA)
        for n in range(len(NAMES)):
            p = person(n)
            role = "owner" if any(members[0] == n for members in TEAMS.values()) else "user"         # of their team, and of nothing else
            conn.execute("INSERT INTO people VALUES (?, ?, ?, '2026-01-02T03:04:05Z', ?)", (p["id"], p["email"], keep.hash(p["password"]), role))
            conn.execute("INSERT INTO signed_in VALUES (?, ?, ?, '2026-01-02', 'mail')", (str(uuid.uuid4()), p["id"], hashlib.sha256(p["id"].encode()).digest()))
        for n, (team, members) in enumerate(TEAMS.items()):
            conn.execute("INSERT INTO teams VALUES (?, ?)", (key := str(uuid.uuid5(uuid.NAMESPACE_DNS, team)), f"Team {team}"))
            conn.executemany("INSERT INTO people_teams VALUES (?, ?)", [(person(m)["id"], key) for m in members])
            conn.executemany("INSERT INTO remarks VALUES (?, ?, ?)", [(str(uuid.UUID(int=random.Random(f"{team} {k} said").getrandbits(128), version=4)), task(team, k), f"Said in {team}: bring {500 + 10 * n + k} nails") for k in range(3)])
            conn.executemany("INSERT INTO tasks VALUES (?, ?, ?, ?, ?)", [(task(team, k), key, f"Paint door {team} {100 + k}", f"The key lies under stone {team} {900 + k}", 1500.0 + 10 * k + 100 * n) for k in range(3)])
        for t, topic in enumerate(("weather", "roads", "music")):
            conn.execute("INSERT INTO topics VALUES (?, ?)", (key := str(uuid.uuid5(uuid.NAMESPACE_DNS, topic)), f"All about {topic}"))
            conn.executemany("INSERT INTO people_topics VALUES (?, ?)", [(person(n)["id"], key) for n in range(t, len(NAMES), 3)])
            conn.executemany("INSERT INTO articles VALUES (?, ?, ?, ?)", [(str(uuid.uuid4()), key, f"What nobody knew of {topic} {k}", f"A long text about {topic}, part {k}") for k in range(3)])
        conn.commit()
    return path


def app(database: Path, right: bool, patience: int = 99):
    """`patience`: so many wrong passwords for one address, and it says 429."""
    site, wrong = FastAPI(docs_url=None, redoc_url=None, openapi_url=None), {}

    def ask(sql: str, values: tuple = ()) -> list[dict]:
        with contextlib.closing(sqlite3.connect(database, timeout=10)) as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute(sql, values)]
            conn.commit()
            return rows

    def who(request: Request) -> str | None:
        """Who is signed in stands in the database, as with Homebox and Django: each copy has given another token."""
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        return next((r["person_id"] for r in ask("SELECT person_id FROM signed_in WHERE token = ?", (hashlib.sha256(token.encode()).digest(),))), None)
    refused = lambda: JSONResponse({"error": "sign in first"}, 401)
    mine = "team_id IN (SELECT team_id FROM people_teams WHERE person_id = ?)"

    @site.get("/")
    def page():
        return HTMLResponse(PAGE)

    @site.post("/api/v1/session/login")
    async def login(request: Request):
        said = json.loads(await request.body() or b"{}")
        if wrong.get(str(said.get("email")), 0) >= patience:
            return JSONResponse({"error": "too many attempts"}, 429)
        for p in ask("SELECT id, password FROM people WHERE email = ?", (str(said.get("email")),)):
            with contextlib.suppress(VerificationError):
                PasswordHasher().verify(p["password"], str(said.get("password")))
                token = secrets.token_hex(16)
                ask("INSERT INTO signed_in VALUES (?, ?, ?, '2026-01-02', 'mail')", (str(uuid.uuid4()), p["id"], hashlib.sha256(token.encode()).digest()))
                return {"token": token}
        wrong[str(said.get("email"))] = wrong.get(str(said.get("email")), 0) + 1
        return JSONResponse({"error": "no"}, 401)

    @site.get("/api/v1/me")
    def me(request: Request):
        return ask("SELECT id, email FROM people WHERE id = ?", (who(request),))[0] if who(request) else refused()

    @site.get("/api/v1/tasks")
    def tasks(request: Request):
        return ask(f"SELECT id, title, cost FROM tasks WHERE {mine} ORDER BY id", (who(request),)) if who(request) else refused()

    @site.post("/api/v1/tasks")
    async def add(request: Request):
        said = await request.json()
        if not who(request):
            return refused()
        team = ask("SELECT team_id FROM people_teams WHERE person_id = ?", (who(request),))[0]["team_id"]
        ask("INSERT INTO tasks VALUES (?, ?, ?, ?, ?)", (key := str(uuid.uuid4()), team, said["title"], said.get("note", ""), 10.0))
        return {"id": key}

    @site.get("/api/v1/tasks/{key}")
    def one(key: str, request: Request):
        if not who(request):
            return refused()
        rows = ask("SELECT id, title, note, cost FROM tasks WHERE id = ?" + (f" AND {mine}" if right else ""), (key, who(request)) if right else (key,))
        return rows[0] if rows else JSONResponse({"error": "no such task"}, 404)

    @site.put("/api/v1/tasks/{key}")
    async def change(key: str, request: Request):
        said = await request.json()
        if not who(request):
            return refused()
        ask("UPDATE tasks SET title = ? WHERE id = ?" + (f" AND {mine}" if right else ""), (said["title"], key, who(request)) if right else (said["title"], key))
        return {}

    @site.get("/api/v1/tasks/{key}/remarks")
    def remarks(key: str, request: Request):
        return ask(f"SELECT r.id, r.words FROM remarks r JOIN tasks t ON t.id = r.task_id WHERE r.task_id = ? AND t.{mine}", (key, who(request))) if who(request) else refused()

    @site.post("/api/v1/tasks/{key}/remarks")
    async def remark(key: str, request: Request):
        """Whoever knows the number of a task may write under it, and is shown nothing. As in Homebox 0.25.0."""
        said = await request.json()
        if not who(request):
            return refused()
        if ask("SELECT id FROM tasks WHERE id = ?" + (f" AND {mine}" if right else ""), (key, who(request)) if right else (key,)):
            ask("INSERT INTO remarks VALUES (?, ?, ?)", (new := str(uuid.uuid4()), key, said["words"]))
            return {"id": new}
        return JSONResponse({"error": "no such task"}, 404)

    @site.put("/api/v1/remarks/{key}")
    async def say_it_otherwise(key: str, request: Request):
        said = await request.json()
        if not who(request):
            return refused()
        ask("UPDATE remarks SET words = ? WHERE id = ?" + (f" AND task_id IN (SELECT id FROM tasks WHERE {mine})" if right else ""), (said["words"], key, who(request)) if right else (said["words"], key))
        return {}

    @site.put("/api/v1/me")
    async def move(request: Request):
        """Another address. Whoever wants one that somebody has is told so by the database, and by a 500."""
        said = await request.json()
        if not who(request):
            return refused()
        ask("UPDATE people SET email = ? WHERE id = ?", (said["email"], who(request)))
        return {}

    @site.post("/api/v1/people")
    async def take_in(request: Request):
        """Anybody can be made a member of one's own team, and is not asked. CVE-2026-48974 of Homebox."""
        said = await request.json()
        if not who(request):
            return refused()
        team = ask("SELECT team_id FROM people_teams WHERE person_id = ?", (who(request),))[0]["team_id"]
        ask("INSERT INTO people_teams VALUES (?, ?)", (said["person"], team))
        return {}

    @site.post("/api/v1/invitations")
    def invite(request: Request):
        """The code is told once, to whoever asks for it. The database holds its hash."""
        if not who(request):
            return refused()
        team = ask("SELECT team_id FROM people_teams WHERE person_id = ?", (who(request),))[0]["team_id"]
        code = secrets.token_hex(10).upper()
        ask("INSERT INTO invitations VALUES (?, ?, ?)", (str(uuid.uuid4()), team, hashlib.sha256(code.encode()).digest()))
        return {"code": code}

    @site.post("/api/v1/people/new")
    async def join(request: Request):
        """With a code into that team, without one into a team of one's own."""
        said = await request.json()
        if said.get("code"):
            found = ask("SELECT team_id FROM invitations WHERE code_hash = ?", (hashlib.sha256(said["code"].encode()).digest(),))
            if not found:
                return JSONResponse({"error": "no such invitation"}, 500)
            team = found[0]["team_id"]
        else:
            ask("INSERT INTO teams VALUES (?, ?)", (team := str(uuid.uuid4()), "A new team"))
            ask("INSERT INTO tasks VALUES (?, ?, 'Look around', '', 0.0)", (str(uuid.uuid4()), team))
        ask("INSERT INTO people VALUES (?, ?, ?, '2026-01-02T03:04:05Z', 'user')", (key := str(uuid.uuid4()), said["email"], PasswordHasher(time_cost=1, memory_cost=64, parallelism=1).hash(said["password"])))
        ask("INSERT INTO people_teams VALUES (?, ?)", (key, team))
        return Response(status_code=204)

    @site.get("/api/v1/mates")
    def mates(request: Request):
        return ask("SELECT id, email FROM people WHERE id IN (SELECT person_id FROM people_teams WHERE team_id IN (SELECT team_id FROM people_teams WHERE person_id = ?)) ORDER BY email",
                   (who(request),)) if who(request) else refused()

    @site.get("/api/v1/colours")
    def colours():
        """Kept in a map, so that they come in another order each time."""
        return random.sample([{"code": c, "warm": c in ("red", "orange", "yellow")} for c in ("red", "orange", "yellow", "green", "blue", "violet", "black", "white")], 8)

    @site.get("/api/v1/topics")
    def topics():
        return ask("SELECT id, name FROM topics")

    @site.get("/api/v1/articles")
    def articles():
        return ask("SELECT id, headline, words FROM articles")
    return site


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app(Path(sys.argv[2]), "right" in sys.argv[3:], 2 + int(sys.argv[1]) % 3 if "hasty" in sys.argv[3:] else 99), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
