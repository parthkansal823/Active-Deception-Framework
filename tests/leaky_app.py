"""A small site with a search box that pastes what it is given into its query. For tests/test_breach.py and tests/test_judge.py.

    python -B tests/leaky_app.py PORT DATABASE          # a SQLite file, postgresql://... or mysql://...
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import random
import sqlite3
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PEOPLE = ["amara", "bilal", "chitra", "dmitri", "esther", "farouk", "greta", "hiroshi", "imani", "jorge", "kavita", "lukas"]
SCHEMA = """CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT, password TEXT, phone TEXT);
CREATE TABLE visits (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), diagnosis TEXT, day TEXT);
CREATE TABLE pages (id INTEGER PRIMARY KEY, title TEXT, made INTEGER DEFAULT 1798607900);"""
digest = lambda s: hashlib.sha256(s.encode()).hexdigest()


def fill(path: Path) -> Path:
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    ill = ["asthma", "migraine", "a broken wrist", "asthma", "hay fever", "migraine"]
    for i, name in enumerate(PEOPLE, 1):
        db.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)", (i, name, f"{name}@clinic.example", digest(f"pw-{name}"), f"+9198{i:02d}55{i * 37 % 1000:03d}1"))
        db.execute("INSERT INTO visits VALUES (?, ?, ?, ?)", (i, i, ill[i % 6], "2026-11-02"))
    db.executemany("INSERT INTO pages VALUES (?, ?, 0)", [(1, "Opening hours"), (2, "How to find us"), (3, "Our team")])
    db.commit()
    db.close()
    return path


#: The same clinic as other people would set it up in PostgreSQL, with a few of its own types.
SCHEMA_PG = """CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE TYPE mood AS ENUM ('fine', 'ill');
CREATE TABLE users (id SERIAL PRIMARY KEY, username VARCHAR(80) UNIQUE NOT NULL, email TEXT, password TEXT, phone VARCHAR(16), active BOOLEAN NOT NULL DEFAULT true, more JSONB, role TEXT DEFAULT 'nurse' CHECK (role IN ('nurse', 'doctor')));
CREATE TABLE visits (id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id INTEGER REFERENCES users(id), diagnosis TEXT, day DATE, price NUMERIC(8,2), was mood DEFAULT 'ill');
CREATE TABLE pages (id SERIAL PRIMARY KEY, title TEXT, made TIMESTAMPTZ DEFAULT '2026-12-30 10:05:00+05:30', long INTEGER GENERATED ALWAYS AS (length(title)) STORED);
CREATE TABLE letters (id UUID PRIMARY KEY, user_id INTEGER REFERENCES users(id), said TEXT, scan BYTEA, colour TEXT UNIQUE); CREATE TABLE seen (user_id INTEGER, at TEXT);"""


def fill_postgres(address: str, source: Path) -> None:
    """What `fill` has put into a SQLite file."""
    import uuid

    import psycopg
    with psycopg.connect(address) as to, sqlite3.connect(source) as db:
        to.execute(SCHEMA_PG)
        for row in db.execute("SELECT username, email, password, phone FROM users ORDER BY id"):
            to.execute("INSERT INTO users (username, email, password, phone, active, more) VALUES (%s, %s, %s, %s, %s, %s)", (*row, row[0] != "imani", json.dumps({"likes": ["tea", 7]})))
        for row in db.execute("SELECT user_id, diagnosis, day FROM visits ORDER BY id"):
            to.execute("INSERT INTO visits (user_id, diagnosis, day, price) VALUES (%s, %s, %s, 12.50)", row)
            to.execute("INSERT INTO letters VALUES (%s, %s, %s, %s, %s)", (uuid.UUID(int=row[0] * 7919), row[0], f"Dear Dr Rao, about my {row[1]}", bytes([row[0], 0, 255]), f"shade {row[0]}"))
            to.execute("INSERT INTO seen VALUES (1, 'x')")                 # no key, and all the same
        for row in db.execute("SELECT title FROM pages ORDER BY id"):
            to.execute("INSERT INTO pages (title) VALUES (%s)", row)


class _Postgres:
    def __init__(self, address: str) -> None:
        import psycopg
        self.conn = psycopg.connect(address)

    def __enter__(self):
        self.conn.__enter__()
        return self

    def __exit__(self, *what) -> None:
        self.conn.__exit__(*what)

    def execute(self, sql: str, given: tuple = ()):
        import psycopg
        try:
            return self.conn.execute(sql.replace("?", "%s"), given) if given else self.conn.execute(sql)
        except psycopg.Error as e:
            self.conn.rollback()
            raise sqlite3.OperationalError(str(e)) from e


#: And in MariaDB. The trigger writes down who was changed, which nobody may do while rows are put right.
SCHEMA_MY = """CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(80) UNIQUE NOT NULL, email VARCHAR(200), password TEXT, phone VARCHAR(16), active TINYINT(1) NOT NULL DEFAULT 1, more JSON, role ENUM('nurse', 'doctor') DEFAULT 'nurse')
CREATE TABLE visits (id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id INT, diagnosis TEXT, day DATE, price DECIMAL(8,2), was VARCHAR(10) DEFAULT 'ill' CHECK (was IN ('fine', 'ill')), FOREIGN KEY (user_id) REFERENCES users(id))
CREATE TABLE pages (id INT AUTO_INCREMENT PRIMARY KEY, title VARCHAR(200), made TIMESTAMP DEFAULT '2026-12-30 10:05:00', length INT GENERATED ALWAYS AS (char_length(title)) STORED)
CREATE TABLE letters (id CHAR(36) PRIMARY KEY, user_id INT, said LONGTEXT, scan BLOB, colour VARCHAR(20) UNIQUE, FOREIGN KEY (user_id) REFERENCES users(id))
CREATE TABLE seen (user_id INT, at VARCHAR(20))
CREATE TRIGGER changed AFTER UPDATE ON users FOR EACH ROW INSERT INTO seen VALUES (NEW.id, 'changed')
CREATE TRIGGER came AFTER INSERT ON letters FOR EACH ROW INSERT INTO seen VALUES (NEW.user_id, 'wrote; and more')"""


def fill_mariadb(address: str, source: Path) -> None:
    import uuid
    with _Maria(address) as to, contextlib.closing(sqlite3.connect(source)) as db:
        for said in SCHEMA_MY.split("\n"):
            to.execute(said)
        for row in db.execute("SELECT username, email, password, phone FROM users ORDER BY id"):
            to.execute("INSERT INTO users (username, email, password, phone, active, more) VALUES (?, ?, ?, ?, ?, ?)", (*row, row[0] != "imani", json.dumps({"likes": ["tea", 7]})))
        for row in db.execute("SELECT user_id, diagnosis, day FROM visits ORDER BY id"):
            to.execute("INSERT INTO visits (user_id, diagnosis, day, price) VALUES (?, ?, ?, 12.50)", row)
            to.execute("INSERT INTO letters VALUES (?, ?, ?, ?, ?)", (str(uuid.UUID(int=row[0] * 7919)), row[0], f"Dear Dr Rao, about\nmy \\ {row[1]}", bytes([row[0], 0, 255]), f"shade {row[0]}"))
        for row in db.execute("SELECT title FROM pages ORDER BY id"):
            to.execute("INSERT INTO pages (title) VALUES (?)", row)


class _Maria:
    def __init__(self, address: str) -> None:
        import pymysql
        at = urllib.parse.urlsplit(address)
        self.conn = pymysql.connect(host=at.hostname, port=at.port, user=at.username, password=at.password, database=at.path.strip("/"), charset="utf8mb4")

    def __enter__(self):
        return self

    def __exit__(self, kind, *_) -> None:
        (self.conn.rollback if kind else self.conn.commit)()
        self.conn.close()

    def execute(self, sql: str, given: tuple = ()):
        import pymysql
        c = self.conn.cursor()
        try:
            c.execute(sql.replace("?", "%s") if given else sql, given or None)
        except pymysql.Error as e:
            raise sqlite3.OperationalError(str(e)) from e
        return c


def opened(where: str):
    return _Postgres(where) if where.startswith("postgresql:") else _Maria(where) if where.startswith("mysql:") else sqlite3.connect(where)


def token(name: str, key: bytes = b"a word from a list") -> str:
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    head = ".".join(b64(json.dumps(x).encode()) for x in ({"alg": "HS256"}, {"sub": name, "iat": int(time.time())}))
    return f"{head}.{b64(hmac.new(key, head.encode(), hashlib.sha256).digest())}"


USED: set = set()


class Handler(BaseHTTPRequestHandler):
    def answer(self, status: int, said) -> None:
        body = json.dumps(said).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def who(self) -> str:
        given = self.headers.get("Authorization", "").removeprefix("Bearer ").split(".")
        if len(given) != 3:
            return ""
        name = json.loads(base64.urlsafe_b64decode(given[1] + "=="))["sub"]
        good = hmac.new(b"a word from a list", ".".join(given[:2]).encode(), hashlib.sha256).digest()
        return name if base64.urlsafe_b64encode(good).rstrip(b"=").decode() == given[2] else ""

    def do_GET(self) -> None:
        at = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(at.query))
        with opened(sys.argv[2]) as db:
            if at.path == "/search":
                try:
                    return self.answer(200, [list(r) for r in db.execute(f"SELECT id, title FROM pages WHERE title LIKE '%{q.get('q', '')}%'")])
                except sqlite3.Error:
                    return self.answer(500, "error")
            if at.path == "/export":            # no link leads here, and nobody is asked who they are
                return self.answer(200, [list(r) for r in db.execute("SELECT username, email FROM users ORDER BY id")])
            if at.path == "/riddle":            # every copy draws its own
                a, b = random.sample(range(1, 40), 2)
                return self.answer(200, {"riddle": f"{a}+{b}", "answer": str(a + b)})
            if at.path == "/money":             # sorted by name, and two have the same: which of them comes first is chance
                two = random.sample(["XCG", "ANG"], 2)
                return self.answer(200, [{"code": c, "name": n} for c, n in (("INR", "Indian rupee"), *((c, "Guilder") for c in two), ("USD", "US dollar"))])
            if at.path == "/files":             # a list of files, with the time at which each was written
                return self.answer(200, {"page": f"log.txt {(Path(sys.argv[2]).parent / 'written').read_text()} 12 kB"})
            if at.path == "/once" and q.get("of") not in USED:          # a link that works once, as those for a new password do
                USED.add(q.get("of"))
                return self.answer(200, [list(r) for r in db.execute("SELECT username, phone FROM users WHERE id = ?", (q.get("of"),))])
            if at.path == "/me" and (name := self.who()):
                return self.answer(200, dict(zip(("name", "email", "phone", "diagnosis"), db.execute(
                    "SELECT username, email, phone, diagnosis FROM users JOIN visits ON user_id = users.id WHERE username = ?", (name,)).fetchone(), strict=True)))
        self.answer(200 if at.path == "/" else 401 if at.path == "/me" else 404, {})

    def do_POST(self) -> None:
        said = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with opened(sys.argv[2]) as db:
            if self.path == "/pages":                   # a new page, pasted into the statement as well
                try:
                    db.execute(f"INSERT INTO pages (title) VALUES ('{said['title']}')")
                    return self.answer(200, {"number": db.execute("SELECT max(id) FROM pages").fetchone()[0]})
                except sqlite3.Error:
                    return self.answer(500, "error")
            if self.path == "/pages/later":             # answers first and writes afterwards, sooner or later
                self.answer(200, {})
                time.sleep(random.random() / 20)
                return db.execute("INSERT INTO pages (title) VALUES (?)", (said["title"],))
            if self.path == "/me/email" and (name := self.who()):
                db.execute("UPDATE users SET email = ? WHERE username = ?", (said["email"], name))
                return self.answer(200, {})
            row = db.execute("SELECT username FROM users WHERE username = ? AND password IN (?, ?)", (said.get("username"), str(said.get("password")), digest(str(said.get("password"))))).fetchone()
        self.answer(*((200, {"token": token(row[0])}) if row else (401, {})))

    def log_message(self, *_) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
