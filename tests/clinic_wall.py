"""The clinic with a wall for everybody and a list for whoever runs it, and repairs that take them away. For tests/test_retest_of_use.py.

    python -B tests/clinic_wall.py PORT FOLDER VERSION
"""

from __future__ import annotations

import contextlib
import sqlite3
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests import clinic_versions  # noqa: E402

WALL = '''return ask("SELECT notes.text, patients.full_name, patients.email FROM notes JOIN patients ON patients.id = notes.patient_id ORDER BY notes.id")'''
LIST = '''return ask("SELECT id, username, email, role FROM patients ORDER BY id")'''
ROUTES = f'''
    @site.get("/api/wall")
    def wall(request: Request):
        {WALL}

    @site.get("/api/everybody")
    def everybody(request: Request):
        if not who(request):
            return JSONResponse({{"error": "sign in first"}}, 401)
        {LIST}

    return site
'''
VERSIONS = {
    "as it is": [],
    "right": [(WALL, WALL.replace(", patients.email", "")), (LIST, '''if ask("SELECT role FROM patients WHERE id = ?", (who(request),))[0]["role"] != "admin":
            return JSONResponse({"error": "not for you"}, 403)
        ''' + LIST)],
    # nobody gets what is others', and two people of use to nobody that day miss something
    "everybody sees their own": [(WALL, WALL.replace('ORDER BY notes.id")', 'WHERE patients.id = ? ORDER BY notes.id", (who(request) or 0,))')), (LIST, LIST.replace('ORDER BY id")', 'WHERE id = ?", (who(request),))'))],
    "nobody sees who wrote it": [(WALL, WALL.replace(", patients.full_name, patients.email", "")), (LIST, 'return []')],
}


def source(version: str) -> str:
    text = clinic_versions.source("as it is").replace("\n    return site\n", ROUTES)
    for old, new in VERSIONS[version]:
        if text.count(old) != 1:
            raise ValueError(f"{version}: {old!r} is there {text.count(old)} times")
        text = text.replace(old, new)
    return text


def fill(path: Path) -> Path:
    with contextlib.closing(sqlite3.connect(clinic_versions.fill(path))) as conn:
        conn.execute("ALTER TABLE patients ADD COLUMN role TEXT DEFAULT 'patient'")
        conn.execute("UPDATE patients SET role = 'admin' WHERE id = 1")
        conn.commit()
    return path


if __name__ == "__main__":
    import uvicorn
    clinic = types.ModuleType("clinic")
    sys.modules["clinic"] = clinic
    exec(compile(source(sys.argv[3]), "clinic.py", "exec"), clinic.__dict__)
    uvicorn.run(clinic.app(Path(sys.argv[2]) / "clinic.db"), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
