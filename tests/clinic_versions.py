"""The clinic of the demonstration, repaired rightly and wrongly. For tests/test_retest.py.

    python -B tests/clinic_versions.py PORT FOLDER VERSION
"""

from __future__ import annotations

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
SEARCH = '''return ask(f"SELECT name, speciality, room FROM doctors WHERE name LIKE '%{q}%' OR speciality LIKE '%{q}%'")'''
PATIENT = '''row = ask("SELECT id, username, full_name, email, phone, diagnosis FROM patients WHERE id = ?", (number,))'''
#: Beside what the demonstration has: patients keep notes, and whoever is signed in can delete anybody's (hole 3).
NOTES = '''
    def write(sql: str, values: tuple) -> int:
        with contextlib.closing(sqlite3.connect(database, timeout=10)) as conn:
            done = conn.execute(sql, values)
            conn.commit()
            return done.lastrowid

    @site.post("/api/notes")
    async def note(request: Request):
        said, n = await request.json(), who(request)
        return {"id": write("INSERT INTO notes (patient_id, text) VALUES (?, ?)", (n, said["text"]))} if n else JSONResponse({"error": "sign in first"}, 401)

    @site.delete("/api/notes/{number}")
    def forget(number: int, request: Request):
        if not who(request):
            return JSONResponse({"error": "sign in first"}, 401)
        write("DELETE FROM notes WHERE id = ?", (number,))
        return {}

    return site
'''
DELETE = '''write("DELETE FROM notes WHERE id = ?", (number,))'''
MINE = '''if who(request) != number:
            return JSONResponse({"error": "not yours"}, 403)
        '''
VERSIONS = {
    "as it is": [],
    "right": [(SEARCH, '''return ask("SELECT name, speciality, room FROM doctors WHERE name LIKE ? OR speciality LIKE ?", (f"%{q}%", f"%{q}%"))'''), (PATIENT, MINE + PATIENT),
              (DELETE, '''write("DELETE FROM notes WHERE id = ? AND patient_id = ?", (number, who(request)))''')],
    # what people do when they have one request before them
    "one quote taken out": [(SEARCH, '''q = q.replace("'", "", 1); ''' + SEARCH), (PATIENT, MINE + PATIENT)],
    "a word forbidden": [(SEARCH, '''q = "" if "UNION" in q else q; ''' + SEARCH), (PATIENT, MINE + PATIENT)],
    "many words forbidden": [(SEARCH, '''q = "" if any(w in q.lower() for w in ("'", '"', "--", ";", "union", "select", "or")) else q; ''' + SEARCH), (PATIENT, MINE + PATIENT)],
    "one patient protected": [(SEARCH, '''q = q.replace("'", "''"); ''' + SEARCH), (PATIENT, '''if number == VICTIM:
            return JSONResponse({"error": "not yours"}, 403)
        ''' + PATIENT)],
    "search switched off": [(SEARCH, "return []"), (PATIENT, MINE + PATIENT)],
    # nobody gets what is others', and those to whom it belongs do not get it either
    "nobody can delete": [(DELETE, '''return JSONResponse({"error": "no such note"}, 404)''')],
    "it only says so": [(DELETE, "pass")],
    "nobody can sign in": [('tokens[token := secrets.token_hex(16)] = row[0]["id"]', 'return JSONResponse({"error": "later"}, 503)')],
}


def source(version: str, victim: int = 0) -> str:
    text = (Path(__file__).resolve().parent.parent / "demo/clinic.py").read_text(encoding="utf-8").replace("\n    return site\n", NOTES)
    for old, new in VERSIONS[version]:
        if text.count(old) != 1:
            raise ValueError(f"{version}: {old!r} is there {text.count(old)} times")
        text = text.replace(old, new.replace("VICTIM", str(victim)))
    return text


def fill(path: Path) -> Path:
    import contextlib
    import sqlite3

    from demo.clinic import fill as filled
    with contextlib.closing(sqlite3.connect(filled(path))) as conn:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id INTEGER REFERENCES patients(id), text TEXT)")
        conn.executemany("INSERT INTO notes (patient_id, text) VALUES (?, ?)", [(n, f"What the doctor said to number {n}") for n in range(1, 9)])
        conn.commit()
    return path


if __name__ == "__main__":
    import uvicorn
    clinic = types.ModuleType("clinic")
    sys.modules["clinic"] = clinic
    exec(compile(source(sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 0), "clinic.py", "exec"), clinic.__dict__)
    uvicorn.run(clinic.app(Path(sys.argv[2]) / "clinic.db"), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
