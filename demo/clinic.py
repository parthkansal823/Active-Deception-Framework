"""
A clinic's website for the demonstration, with two holes that real websites have. Everybody in it is invented.

    python demo/clinic.py PORT FOLDER           (its database is FOLDER/clinic.db)

Hole 1: whoever is signed in can read any patient's record by changing the number in the address.
Hole 2: the search box pastes what it is given into its query.
"""

from __future__ import annotations

import contextlib
import hashlib
import random
import secrets
import sqlite3
import sys
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

FIRST = "Aarav Bhavna Chirag Deepika Esha Farhan Gauri Harsh Ishita Jatin Kavya Lakshman Meera Naveen Ojas Pooja Qasim Ritu Sanjay Tara Uday Vani Wasim Yash Zoya Anita Bharat Chandni Dinesh Ekta".split()
LAST = "Sharma Verma Iyer Khan Reddy Nair Bose Gill Mehra Joshi Pillai Saxena Rathore Kulkarni Dutta".split()
ILL = ["Asthma", "Migraine", "Type 2 diabetes", "Anxiety", "High blood pressure", "Hepatitis B", "Epilepsy", "Pregnancy, week 9", "Depression", "Kidney stones"]
SCHEMA = """
CREATE TABLE patients (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, full_name TEXT, email TEXT, phone TEXT, password TEXT NOT NULL, diagnosis TEXT);
CREATE TABLE doctors (id INTEGER PRIMARY KEY, name TEXT, speciality TEXT, room TEXT);
"""
DOCTORS = [("Dr. S. Rao", "Heart", "A-12"), ("Dr. P. Menon", "Children", "B-03"), ("Dr. K. Bhatt", "Skin", "A-07"), ("Dr. L. Thomas", "Eyes", "C-01"), ("Dr. N. Siddiqui", "Bones", "B-11")]
SCRIPT = """const api={get:(u,t)=>fetch(u,{headers:t?{Authorization:"Bearer "+t}:{}}),post:(u,b)=>fetch(u,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)})};
const signIn=(u,p)=>api.post("/api/login",{username:u,password:p}), me=t=>api.get("/api/me",t), patient=(e,t)=>api.get(`/api/patients/${e}`,t);
const change=(d,t)=>fetch("/api/me",{method:"POST",headers:{Authorization:"Bearer "+t},body:JSON.stringify(d)}), doctors=()=>api.get("/api/doctors"), search=q=>api.get("/api/search?q="+encodeURIComponent(q));"""


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def people() -> list[dict]:
    """The same thirty each time, so that whoever shows this knows the password: that of patient 1 is `clinic-1`."""
    rng, out = random.Random(7), []
    for n, first in enumerate(FIRST, 1):
        last = rng.choice(LAST)
        out.append({"id": n, "username": f"{first.lower()}{rng.randint(10, 99)}", "full_name": f"{first} {last}", "email": f"{first.lower()}.{last.lower()}@citymail.test", "phone": f"+91 98{rng.randint(10_000_000, 99_999_999)}",
                    "password": f"clinic-{n}", "diagnosis": rng.choice(ILL)})
    return out


def fill(path: Path) -> Path:
    with contextlib.closing(sqlite3.connect(path)) as conn:
        conn.executescript(SCHEMA)
        for p in people():
            conn.execute("INSERT INTO patients VALUES (?, ?, ?, ?, ?, ?, ?)", (p["id"], p["username"], p["full_name"], p["email"], p["phone"], digest(p["password"]), p["diagnosis"]))
        conn.executemany("INSERT INTO doctors (name, speciality, room) VALUES (?, ?, ?)", DOCTORS)
        conn.commit()
    return path


def app(database: Path) -> FastAPI:
    site, tokens = FastAPI(docs_url=None, redoc_url=None, openapi_url=None), {}

    def ask(sql: str, values: tuple = ()) -> list[dict]:
        with contextlib.closing(sqlite3.connect(database, timeout=10)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(sql, values)]

    def who(request: Request) -> int | None:
        return tokens.get(request.headers.get("authorization", "").removeprefix("Bearer "))

    @site.get("/", response_class=HTMLResponse)
    def front():
        return f"<!doctype html><title>City Clinic</title><h1>City Clinic</h1><p>Find a doctor, or sign in to see your record.</p><script>{SCRIPT}</script>"

    @site.post("/api/login")
    async def login(request: Request):
        said = await request.json()
        row = ask("SELECT id FROM patients WHERE username = ? AND password = ?", (str(said.get("username")), digest(str(said.get("password")))))
        if not row:
            return JSONResponse({"error": "wrong name or password"}, 401)
        tokens[token := secrets.token_hex(16)] = row[0]["id"]
        return {"token": token}

    @site.get("/api/me")
    def me(request: Request):
        return ask("SELECT id, username, full_name, email, phone, diagnosis FROM patients WHERE id = ?", (n,))[0] if (n := who(request)) else JSONResponse({"error": "sign in first"}, 401)

    @site.post("/api/me")
    async def change(request: Request):
        said, n = await request.json(), who(request)
        if not n:
            return JSONResponse({"error": "sign in first"}, 401)
        with contextlib.closing(sqlite3.connect(database, timeout=10)) as conn:
            for column in ("phone", "diagnosis"):
                if column in said:
                    conn.execute(f"UPDATE patients SET {column} = ? WHERE id = ?", (str(said[column]), n))
            conn.commit()
        return me(request)

    @site.get("/api/patients/{number}")
    def patient(number: int, request: Request):
        if not who(request):
            return JSONResponse({"error": "sign in first"}, 401)
        row = ask("SELECT id, username, full_name, email, phone, diagnosis FROM patients WHERE id = ?", (number,))      # hole 1: whose record it is, is not asked
        return row[0] if row else JSONResponse({"error": "no such patient"}, 404)

    @site.get("/api/doctors")
    def doctors():
        return ask("SELECT id, name, speciality, room FROM doctors")

    @site.get("/api/search")
    def search(q: str = ""):
        try:
            return ask(f"SELECT name, speciality, room FROM doctors WHERE name LIKE '%{q}%' OR speciality LIKE '%{q}%'")          # hole 2
        except sqlite3.Error as e:
            return JSONResponse({"error": str(e)}, 500)

    return site


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app(Path(sys.argv[2]) / "clinic.db"), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
