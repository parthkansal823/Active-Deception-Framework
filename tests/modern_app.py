"""
A small website as they are built now, for the tests: one page drawn by a script, a JSON API behind it, a token that says nothing, keys for other programs,
files, GraphQL. People decide who sees a post, and let others into their rooms. It has one hole, of a kind found in real ones: the page of posts believes the address.

    python tests/modern_app.py PORT FOLDER      (its database is FOLDER/board.db)
    python tests/modern_app.py PORT postgresql://...      or mysql://...
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import sqlite3
import sys
import urllib.parse
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

NAMES = ["anil", "bela", "chand", "devi", "elan", "firoz", "gita", "hari", "isha", "jaya"]
SCHEMA = """
CREATE TABLE account (id INTEGER PRIMARY KEY, handle TEXT NOT NULL UNIQUE, mail TEXT, full_name TEXT, pass_hash TEXT NOT NULL,
                      rank TEXT NOT NULL CHECK (rank IN ('OWNER', 'PLAIN')), api_key TEXT NOT NULL UNIQUE);
CREATE TABLE post (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL, body TEXT, audience TEXT NOT NULL CHECK (audience IN ('PUBLIC', 'TEAM', 'SECRET')));
CREATE TABLE label (name TEXT NOT NULL, author_id INTEGER NOT NULL, UNIQUE (name, author_id));
CREATE TABLE room (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL, title TEXT, about TEXT, looks TEXT);
CREATE TABLE room_person (account_id INTEGER NOT NULL, room_id INTEGER NOT NULL, UNIQUE (account_id, room_id));
CREATE TABLE card (id INTEGER PRIMARY KEY, room_id INTEGER NOT NULL, position INTEGER, body TEXT);
CREATE TABLE link (id INTEGER PRIMARY KEY, room_id INTEGER NOT NULL, password TEXT);
CREATE TABLE upload (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL, filename TEXT, content BLOB);
"""
SCRIPT = """const api={get:u=>fetch(u),post:(u,b)=>fetch(u,{method:"POST",body:JSON.stringify(b)})};
const enter=(h,p)=>api.post("/api/enter",{handle:h,pass:p}), join=(h,m,p)=>api.post("/api/accounts",{handle:h,mail:m,pass:p});
const me=()=>api.get("/api/me"), wall=()=>api.get("/api/posts"), one=e=>api.get(`/api/posts/${e}`), who=e=>api.get(`/api/accounts/${e}`);
const say=(b,a)=>api.post("/api/posts",{body:b,audience:a}), team=()=>api.get("/api/members"), file=e=>api.get(`/api/uploads/${e}`), ask=q=>api.post("/graphql",{query:q});
const v2=client({baseUrl:"/api/v2"}), rooms=()=>v2.get({url:"/rooms"}), room=e=>v2.get({headers:{accept:"json"},url:`/rooms/${e}`}), about=(e,t)=>v2.put({url:`/rooms/${e}`,body:{about:t}});
const routes=["/","/login","/wall","/settings"];"""


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def person(n: int) -> dict:
    name = NAMES[n]
    return {"id": n + 1, "handle": f"{name}{70 + n}", "mail": f"{name}.real{n}@mail.test", "full_name": f"{name.title()} Realname", "password": f"Real-{name}-{n}"}


def fill(path: Path) -> Path:
    with sqlite3.connect(path) as conn:
        conn.executescript(SCHEMA)
        for n in range(len(NAMES)):
            p = person(n)
            conn.execute("INSERT INTO account VALUES (?, ?, ?, ?, ?, ?, ?)", (p["id"], p["handle"], p["mail"], p["full_name"], sha256(p["password"]), "PLAIN" if n else "OWNER",
                                                                               sha256(f"key{n}")[:40]))
            for audience in ("PUBLIC", "TEAM", "SECRET"):
                conn.execute("INSERT INTO post (author_id, body, audience) VALUES (?, ?, ?)", (n + 1, f"Real {audience.lower()} words written by {NAMES[n]}", audience))
            conn.executemany("INSERT INTO label VALUES (?, ?)", [("money", n + 1), ("health", n + 1)])
            conn.execute("INSERT INTO room (owner_id, title, looks) VALUES (?, ?, ?)", (n + 1, f"Real room of {NAMES[n]}",
                                                                                        f'{{"sort": "asc", "only": "by {p["handle"]}", "pinned": "Real pin of {NAMES[n]}", "open":true}}'))
            conn.execute("INSERT INTO room_person VALUES (?, ?)", ((n + 1) % len(NAMES) + 1, n + 1))        # everybody has let the next one in
            conn.executemany("INSERT INTO card (room_id, position, body) VALUES (?, ?, ?)", [(n + 1, i, f"Real card {i} in the room of {NAMES[n]}") for i in (1, 2)])
            conn.execute("INSERT INTO upload (author_id, filename, content) VALUES (?, ?, ?)", (n + 1, f"letter-of-{NAMES[n]}.txt", f"A real letter of {NAMES[n]}, not for you".encode()))
    conn.close()
    return path


def fill_postgres(address: str, source: Path) -> None:
    """What `fill` has put into a SQLite file. Who may see a post is a type of its own here, and the numbers come from counters."""
    import psycopg
    schema = SCHEMA.replace("id INTEGER PRIMARY KEY", "id SERIAL PRIMARY KEY").replace("BLOB", "BYTEA").replace("audience TEXT NOT NULL CHECK (audience IN ('PUBLIC', 'TEAM', 'SECRET'))", "audience seen_by NOT NULL")
    with psycopg.connect(address) as to, sqlite3.connect(source) as db:
        to.execute("CREATE TYPE seen_by AS ENUM ('PUBLIC', 'TEAM', 'SECRET');" + schema)
        for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            found = db.execute(f"SELECT * FROM {table} ORDER BY rowid")
            for row in found.fetchall():
                to.execute(f"INSERT INTO {table} VALUES ({', '.join(['%s'] * len(row))})", row)
            if found.description[0][0] == "id":
                to.execute(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), (SELECT max(id) FROM {table}))")


def _asked_of_postgres(address: str, q: str, a: tuple) -> list[tuple]:
    import psycopg
    try:
        with psycopg.connect(address) as conn:
            done = conn.execute(q.replace("?", "%s"), a)
            return done.fetchall() if done.description else []
    except psycopg.IntegrityError as e:
        raise sqlite3.IntegrityError(str(e)) from None


def fill_mariadb(address: str, source: Path) -> None:
    from adf.decoy.live import Connection
    schema = re.sub(r"\b(handle|api_key|mail|password|slug|token|key|session_key|filename|name) TEXT", r"\1 VARCHAR(190)", SCHEMA.replace("id INTEGER PRIMARY KEY", "id INTEGER AUTO_INCREMENT PRIMARY KEY"))
    schema = schema.replace("audience TEXT NOT NULL CHECK (audience IN ('PUBLIC', 'TEAM', 'SECRET'))", "audience ENUM('PUBLIC', 'TEAM', 'SECRET') NOT NULL").replace("BLOB", "LONGBLOB")
    with contextlib.closing(Connection(address)) as to, sqlite3.connect(source) as db:
        to.execute("SET foreign_key_checks = 0")
        for said in filter(str.strip, schema.split(";")):
            to.execute(said)
        for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            for row in db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall():
                to.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(row))})", row)


def _asked_of_mariadb(address: str, q: str, a: tuple) -> list[tuple]:
    import pymysql
    at = urllib.parse.urlsplit(address)
    with contextlib.closing(pymysql.connect(host=at.hostname, port=at.port, user=at.username, password=at.password, database=at.path.strip("/"), charset="utf8mb4", autocommit=True)) as conn, conn.cursor() as c:
        try:
            c.execute(re.sub(r'"(\w+)"', r"`\1`", q).replace("?", "%s"), a or None)
        except pymysql.IntegrityError as e:
            raise sqlite3.IntegrityError(str(e)) from None
        return list(c.fetchall())


def make(path: Path | str) -> FastAPI:
    app, tokens = FastAPI(openapi_url=None), {}

    def db(q: str, *a) -> list[tuple]:
        if str(path).startswith("postgresql:"):
            return _asked_of_postgres(str(path), q, a)
        if str(path).startswith("mysql:"):
            return _asked_of_mariadb(str(path), q, a)
        with sqlite3.connect(path, timeout=10) as conn:
            rows = conn.execute(q, a).fetchall()
        conn.close()
        return rows

    def visitor(r: Request) -> int | None:
        key = r.query_params.get("apiKey")
        if key:
            return next((i for (i,) in db("SELECT id FROM account WHERE api_key = ?", key)), None)
        return tokens.get(r.headers.get("authorization", "").removeprefix("Bearer "))

    def posts(rows) -> list[dict]:
        return [{"id": i, "authorId": a, "author": h, "body": b, "audience": s} for i, a, h, b, s in rows]

    no = JSONResponse({"error": "sign in first"}, 401)
    select = "SELECT p.id, p.author_id, a.handle, p.body, p.audience FROM post p JOIN account a ON a.id = p.author_id WHERE "

    @app.post("/api/enter")
    async def enter(r: Request):
        said = await r.json()
        found = db("SELECT id FROM account WHERE handle = ? AND pass_hash = ?", said.get("handle"), sha256(str(said.get("pass"))))
        if not found:
            return JSONResponse({"error": "wrong name or password"}, 401)
        token = secrets.token_hex(20)
        tokens[token] = found[0][0]
        return {"sessionKey": token}

    @app.post("/api/accounts")
    async def join(r: Request):
        said = await r.json()
        if not all(said.get(k) for k in ("handle", "mail", "pass")):
            return JSONResponse({"error": "incomplete"}, 400)
        key = secrets.token_hex(20)
        try:
            db("INSERT INTO account (handle, mail, full_name, pass_hash, rank, api_key) VALUES (?, ?, ?, ?, 'PLAIN', ?)", said["handle"], said["mail"], "", sha256(said["pass"]), key)
        except sqlite3.IntegrityError:
            return JSONResponse({"error": "that name is taken"}, 409)
        return {"handle": said["handle"], "apiKey": key}

    @app.get("/api/me")
    def me(r: Request):
        who = visitor(r)
        if who is None:
            return no
        i, h, m, n, k = db("SELECT id, handle, mail, full_name, api_key FROM account WHERE id = ?", who)[0]
        return {"id": i, "handle": h, "mail": m, "name": n, "apiKey": k, "labels": [x for (x,) in db("SELECT name FROM label WHERE author_id = ?", who)]}

    @app.get("/api/accounts/{n}")
    def account(n: int):
        found = db("SELECT id, handle, mail, full_name FROM account WHERE id = ?", n)
        return dict(zip(("id", "handle", "mail", "name"), found[0], strict=True)) if found else JSONResponse({}, 404)

    @app.get("/api/members")
    def members(r: Request):
        return no if visitor(r) is None else [h for (h,) in db("SELECT handle FROM account")]

    @app.get("/api/posts")
    def wall(r: Request, audience: str = ""):
        if audience:
            return posts(db(select + "audience = ?", audience))         # the hole: whoever asks for the secret ones gets them
        who = visitor(r)
        return posts(db(select + "audience = 'PUBLIC' OR ? AND (audience = 'TEAM' OR author_id = ?)", who is not None, who))

    @app.get("/api/posts/{n}")
    def post(n: int, r: Request):
        who, found = visitor(r), posts(db(select + "p.id = ?", n))
        open_ = found and (found[0]["audience"] == "PUBLIC" or who and (found[0]["audience"] == "TEAM" or found[0]["authorId"] == who))
        return found[0] if open_ else JSONResponse({}, 404)

    @app.post("/api/posts")
    async def say(r: Request):
        who, said = visitor(r), await r.json()
        if who is None:
            return no
        db("INSERT INTO post (author_id, body, audience) VALUES (?, ?, ?)", who, said["body"], said.get("audience", "SECRET"))
        return {"said": said["body"]}

    def room_of(n: int) -> dict:
        i, owner, title, about, looks = db("SELECT r.id, a.handle, r.title, r.about, r.looks FROM room r JOIN account a ON a.id = r.owner_id WHERE r.id = ?", n)[0]
        return {"id": i, "owner": owner, "title": title, "about": about, "looks": json.loads(looks) if looks else None, "cards": [b for (b,) in db("SELECT body FROM card WHERE room_id = ?", n)]}

    @app.get("/api/v2/rooms")
    def rooms(r: Request):
        who = visitor(r)
        return no if who is None else [room_of(n) for (n,) in db("SELECT id FROM room WHERE owner_id = ? OR id IN (SELECT room_id FROM room_person WHERE account_id = ?) ORDER BY id", who, who)]

    @app.get("/api/v2/rooms/{n}")
    def one_room(n: int, r: Request):
        may = visitor(r) and db("SELECT 1 FROM room WHERE id = ? AND owner_id = ? UNION SELECT 1 FROM room_person WHERE room_id = ? AND account_id = ?", n, visitor(r), n, visitor(r))
        return room_of(n) if may or r.query_params.get("preview") and db("SELECT 1 FROM room WHERE id = ?", n) else JSONResponse({}, 404)       # a second hole

    @app.put("/api/v2/rooms/{n}")
    async def about(n: int, r: Request):
        if not db("SELECT 1 FROM room WHERE id = ? AND owner_id = ?", n, visitor(r)):
            return JSONResponse({}, 404)
        db("UPDATE room SET about = ? WHERE id = ?", (await r.json())["about"], n)
        return room_of(n)

    @app.post("/api/uploads")
    async def upload(r: Request):
        who, form = visitor(r), await r.form()
        if who is None:
            return no
        db("INSERT INTO upload (author_id, filename, content) VALUES (?, ?, ?)", who, form["file"].filename, await form["file"].read())
        return {"id": db("SELECT max(id) FROM upload")[0][0]}

    @app.get("/api/uploads/{n}")
    def download(n: int):
        found = db("SELECT content FROM upload WHERE id = ?", n)            # and anybody may have any file
        return Response(found[0][0], media_type="application/octet-stream") if found else JSONResponse({}, 404)

    @app.post("/graphql")
    async def graphql(r: Request):
        said = json.loads(await r.body())
        return {"data": {"posts": posts(db(select + "audience = 'PUBLIC'"))} if "posts" in said.get("query", "") else {"__typename": "Query"}}

    @app.get("/app.js")
    def script():
        return Response(SCRIPT, media_type="text/javascript")

    @app.get("/{any:path}")
    def page(any: str):
        return HTMLResponse('<!doctype html><title>Board</title><div id="app"></div><script src="/app.js"></script>') if not any.startswith("api/") else JSONResponse({}, 404)

    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(make(sys.argv[2] if sys.argv[2].startswith(("postgresql:", "mysql:")) else Path(sys.argv[2]) / "board.db"), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
