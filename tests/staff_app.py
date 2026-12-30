"""
The clinic of the demonstration with somebody at the front desk, who may read and change every record. A chat assistant signs in as them.
There is no hole in it: whoever is not staff gets 403.

    python tests/staff_app.py PORT FOLDER           (its database is FOLDER/clinic.db)
"""

from __future__ import annotations

import contextlib
import sqlite3
import sys
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo import clinic  # noqa: E402

DESK = {"username": "frontdesk", "password": "clinic-desk"}
SCRIPT = """
const found=n=>api.get("/api/staff/patients?name="+encodeURIComponent(n)), record=(e,t)=>api.get(`/api/staff/patients/${e}`,t);
const correct=(e,d,t)=>fetch(`/api/staff/patients/${e}`,{method:"POST",headers:{Authorization:"Bearer "+t},body:JSON.stringify(d)});"""
_ONE = "SELECT id, username, full_name, email, phone, diagnosis FROM patients WHERE "


def fill(path: Path) -> Path:
    clinic.fill(path)
    with contextlib.closing(sqlite3.connect(path)) as conn:
        conn.execute("ALTER TABLE patients ADD COLUMN role TEXT NOT NULL DEFAULT 'patient'")
        conn.execute("INSERT INTO patients VALUES (31, ?, 'Front Desk', 'desk@cityclinic.test', '+91 9800000031', ?, 'None', 'staff')", (DESK["username"], clinic.digest(DESK["password"])))
        conn.commit()
    return path


def app(database: Path) -> FastAPI:
    if SCRIPT not in clinic.SCRIPT:
        clinic.SCRIPT += SCRIPT
    site = clinic.app(database)
    site.router.routes[:] = [r for r in site.router.routes if getattr(r, "path", "") != "/api/patients/{number}"]       # the clinic's first hole
    me = next(r.endpoint for r in site.router.routes if getattr(r, "path", "") == "/api/me" and "GET" in r.methods)

    def ask(sql: str, values: tuple = ()) -> list[dict]:
        with contextlib.closing(sqlite3.connect(database, timeout=10)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(sql, values)]

    def refused(request: Request) -> JSONResponse | None:
        who = me(request)
        staff = isinstance(who, dict) and ask("SELECT role FROM patients WHERE id = ?", (who["id"],))[0]["role"] == "staff"
        return None if staff else JSONResponse({"error": "staff only"}, 403)

    def one(number: int):
        return next(iter(ask(_ONE + "id = ?", (number,))), None) or JSONResponse({"error": "no such patient"}, 404)

    @site.get("/api/staff/patients")
    def find(request: Request, name: str = ""):
        return refused(request) or ask(_ONE + "full_name LIKE ? AND role = 'patient'", (f"%{name}%",))

    @site.get("/api/staff/patients/{number}")
    def record(number: int, request: Request):
        return refused(request) or one(number)

    @site.post("/api/staff/patients/{number}")
    async def correct(number: int, request: Request):
        if no := refused(request):
            return no
        said = await request.json()
        with contextlib.closing(sqlite3.connect(database, timeout=10)) as conn:
            if "phone" in said:
                conn.execute("UPDATE patients SET phone = ? WHERE id = ?", (str(said["phone"]), number))
            conn.commit()
        return one(number)
    return site


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app(Path(sys.argv[2]) / "clinic.db"), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
