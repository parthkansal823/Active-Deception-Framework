"""A small site with a search box that pastes what it is given into its query. For tests/test_breach.py and tests/test_judge.py.

    python -B tests/leaky_app.py PORT DATABASE
"""

from __future__ import annotations

import base64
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


def token(name: str, key: bytes = b"a word from a list") -> str:
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    head = ".".join(b64(json.dumps(x).encode()) for x in ({"alg": "HS256"}, {"sub": name, "iat": int(time.time())}))
    return f"{head}.{b64(hmac.new(key, head.encode(), hashlib.sha256).digest())}"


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
        with sqlite3.connect(sys.argv[2]) as db:
            if at.path == "/search":
                try:
                    return self.answer(200, [list(r) for r in db.execute(f"SELECT id, title FROM pages WHERE title LIKE '%{q.get('q', '')}%'")])
                except sqlite3.Error:
                    return self.answer(500, "error")
            if at.path == "/riddle":            # every copy draws its own
                a, b = random.sample(range(1, 40), 2)
                return self.answer(200, {"riddle": f"{a}+{b}", "answer": str(a + b)})
            if at.path == "/me" and (name := self.who()):
                return self.answer(200, dict(zip(("name", "email", "phone", "diagnosis"), db.execute(
                    "SELECT username, email, phone, diagnosis FROM users JOIN visits ON user_id = users.id WHERE username = ?", (name,)).fetchone(), strict=True)))
        self.answer(200 if at.path == "/" else 401 if at.path == "/me" else 404, {})

    def do_POST(self) -> None:
        said = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with sqlite3.connect(sys.argv[2]) as db:
            if self.path == "/pages":                   # a new page, pasted into the statement as well
                try:
                    db.execute(f"INSERT INTO pages (title) VALUES ('{said['title']}')")
                    return self.answer(200, {"number": db.execute("SELECT max(id) FROM pages").fetchone()[0]})
                except sqlite3.Error:
                    return self.answer(500, "error")
            row = db.execute("SELECT username FROM users WHERE username = ? AND password = ?", (said.get("username"), digest(str(said.get("password"))))).fetchone()
        self.answer(*((200, {"token": token(row[0])}) if row else (401, {})))

    def log_message(self, *_) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
