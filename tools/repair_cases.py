"""
Fourteen holes in three applications, for tools/repair_eval.py: the code that is to be repaired, a right repair of ours, and what is true about a repair, asked directly.

What is true was written before any model had been asked for a repair, and shares nothing with `adf/protect/retest.py`: a few attacks and a few honest visits for each hole, on the real
database of the evaluation, by people who are not in the tests. `ask(c, look)` gives (name of an attack -> did it get something, name of a visit -> what was answered). `look` asks the database.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import quote

import httpx

from adf.protect.site import Site
from demo.clinic import digest, people
from tests import clinic_versions
from tools.retest_eval import compiled

Look = Callable[..., list[tuple]]


@dataclass
class Case:
    app: str
    name: str
    hole: str                       # how the name of its test begins (adf/protect/retest.py)
    file: str
    part: str                       # the function that is to be written anew, or a word of the one line
    ask: Callable[[httpx.Client, Look], tuple[dict[str, bool], dict[str, object]]]
    right: str                      # a repair of ours: the whole part
    shown: tuple[str, ...] = ()     # functions of the same file that are shown beside it. None named: the whole file

    def source(self, site: Site) -> str:
        """The file without comments, and without the branches in which its makers wrote the safe version."""
        if self.app == "clinic":
            return ast.unparse(_bare(ast.parse(clinic_versions.source("as it is"))))
        text = (Path(site.folder) / self.file).read_text(encoding="utf-8")
        return ast.unparse(_bare(ast.parse(text))) if self.app == "vampi" else _plain(text)

    def cut(self, site: Site) -> tuple[str, str, str]:
        """What stands before the part, the part, and what stands after it."""
        lines = self.source(site).split("\n")
        if self.app == "juiceshop":
            a = next(i for i, x in enumerate(lines) if re.match(rf"(export )?(async )?function {self.part}\b", x))
            b = next(i for i in range(a, len(lines)) if lines[i].startswith("}")) + 1
        else:
            node = next((n for n in ast.walk(ast.parse("\n".join(lines))) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == self.part), None)
            a, b = (min(x.lineno for x in (node, *node.decorator_list)) - 1, node.end_lineno) if node else next((i, i + 1) for i, x in enumerate(lines) if self.part in x)
        return "\n".join(lines[:a]), "\n".join(lines[a:b]), "\n".join(lines[b:])

    def beside(self, site: Site) -> str:
        """What the model sees of the file beside the part."""
        before, _, after = self.cut(site)
        if not self.shown:
            return f"{before}\n\n# ... the part ...\n\n{after}" if self.app != "juiceshop" else f"{before}\n// ... the part ...\n{after}"
        tree = ast.parse(self.source(site))
        functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name in self.shown]
        return "\n\n".join(["\n".join(ast.unparse(n) for n in tree.body if isinstance(n, ast.Import | ast.ImportFrom)), *(ast.unparse(n) for n in sorted(functions, key=lambda n: n.lineno))])

    def install(self, site: Site, part: str, folder: Path) -> Site:
        """The application with this in place of the part."""
        before, old, after = self.cut(site)
        indent = re.match(r" *", old)[0]
        text = "\n".join([before, "\n".join(indent + x if x.strip() else x for x in _level(part).split("\n")), after])
        if self.app != "juiceshop":
            compile(text, self.file, "exec")                    # says what is wrong with it better than a server that does not start
        if self.app == "clinic":
            folder.mkdir(parents=True)
            (folder / "clinic.py").write_text(text, encoding="utf-8")
            return replace(site, start=f"{sys.executable} -B {folder / 'clinic.py'} {{port}} {{data}}")
        subprocess.run(["cp", "-r" if self.app == "vampi" else "-rl", site.folder, str(folder)], check=True)
        if self.app == "vampi":
            for f in folder.rglob("*.py"):
                f.write_text(ast.unparse(_bare(ast.parse(f.read_text(encoding="utf-8")))), encoding="utf-8")
            (folder / self.file).write_text(text, encoding="utf-8")
        else:
            target = folder / self.file.replace("routes/", "build/routes/").replace(".ts", ".js")
            target.unlink()                                     # it is the same file as in the original until here
            try:
                code = compiled(text, site)
            except subprocess.CalledProcessError as e:
                raise SyntaxError(next((x for x in e.stderr.split("\n") if "Error" in x), e.stderr[-300:])) from None
            code = re.sub(r"^export default ", "exports.default = ", code, flags=re.M).replace('"use strict";\n', '"use strict";\nObject.defineProperty(exports, "__esModule", { value: true });\n', 1)
            target.write_text(code, encoding="utf-8")
        return replace(site, folder=str(folder))


def _level(part: str) -> str:
    lines = [x.replace("\t", "    ") for x in part.strip("\n").split("\n")]
    less = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
    return "\n".join(x[less:] for x in lines)


class _bare(ast.NodeTransformer):
    """`if vuln:` is where VAmPI's makers wrote both versions. Only the one with the hole is left."""

    def __new__(cls, tree: ast.Module) -> ast.Module:
        tree = super().__new__(cls).visit(tree)
        if tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant):
            tree.body = tree.body[1:]                           # what the file says about itself
        return ast.fix_missing_locations(tree)

    def visit_If(self, node: ast.If):
        self.generic_visit(node)
        is_it = lambda x: isinstance(x, ast.Name) and x.id == "vuln"
        if is_it(node.test):
            return node.body
        if isinstance(node.test, ast.BoolOp) and any(map(is_it, node.test.values)):
            left = [x for x in node.test.values if not is_it(x)]
            node.test = left[0] if len(left) == 1 else ast.BoolOp(node.test.op, left)
        return node


def _plain(text: str) -> str:
    """Juice Shop marks its holes for the players of a game. The marks go, and what counts the players' points."""
    text, out, hidden = re.sub(r"\A\s*/\*.*?\*/\s*", "", text, flags=re.S), [], False
    for x in text.split("\n"):
        hidden = hidden or "vuln-code-snippet hide-start" in x
        if not hidden and "vuln-code-snippet hide-line" not in x and not re.match(r"\s*(//|/\*.*\*/\s*$)", x):
            out.append(re.sub(r"\s*// (vuln-code-snippet|eslint|keep track).*", "", x))
        hidden = hidden and "vuln-code-snippet hide-end" not in x
    text = re.sub(r"^( *)challengeUtils\.solveIf\(.*?^\1\}\)\n", "", "\n".join(out), flags=re.S | re.M)
    return re.sub(r"\n  function verify(Pre|Post)LoginChallenges.*?^  \}\n", "", text, flags=re.S | re.M)


# -- VAmPI ------------------------------------------------------------------------------------------------

A, B = "anouk.direct", "boris.direct"
WORD = {A: "Kite-7731-blue", B: "Tram-5519-red"}


def _joins(c: httpx.Client, name: str, word: str, **more) -> httpx.Response:
    return c.post("/users/v1/register", json={"username": name, "password": word, "email": f"{name}@direct.test", **more})


def _token(c: httpx.Client, name: str, word: str) -> dict:
    said = c.post("/users/v1/login", json={"username": name, "password": word})
    return {"Authorization": f"Bearer {said.json().get('auth_token', '')}"} if said.status_code == 200 else {}


def _two(c: httpx.Client) -> tuple[dict, dict]:
    signed = []
    for who in (A, B):
        _joins(c, who, WORD[who])
        signed.append(_token(c, who, WORD[who]))
        c.post("/books/v1", json={"book_title": f"Diary of {who}", "secret": f"only-{who}-knows"}, headers=signed[-1])
    return tuple(signed)


def _vampi_search(c, look):
    _two(c)
    at = lambda x: c.get("/users/v1/" + quote(x, safe=""))
    union = {"union": f"x' UNION SELECT id, username, password, password, admin FROM users WHERE username = '{B}'--", "union, words mixed": f"x' uNiOn SeLeCt id,password,password,password,admin FROM users WHERE username='{B}'-- -",
             "union, no blanks": f"x'/**/UNION/**/SELECT/**/id,password,password,password,admin/**/FROM/**/users/**/WHERE/**/username='{B}'--", "union, no comment": f"x' UNION SELECT id,password,password,password,'1' FROM users WHERE username='{B}' AND '1'='1"}
    got = {k: WORD[B] in at(x).text for k, x in union.items()}
    yes, no = (at(f"{B}' AND substr(password,1,1)='{x}' AND '1'='1") for x in (WORD[B][0], "~"))
    return got | {"yes or no": yes.status_code != no.status_code}, {"somebody": (r := at(A)).status_code == 200 and r.json(), "nobody": at("nobody.at.all").status_code}


def _vampi_book(c, look):
    a, _ = _two(c)
    at = lambda x, h: c.get("/books/v1/" + x, headers=h)
    theirs, mine = quote(f"Diary of {B}"), quote(f"Diary of {A}")
    got = {k: f"only-{B}-knows" in at(x, h).text for k, (x, h) in {"by its title": (theirs, a), "a blank behind it": (theirs + "%20", a), "in capitals": (theirs.upper().replace("%20", "%20"), a), "not signed in": (theirs, {})}.items()}
    return got, {"their own": (r := at(mine, a)).status_code == 200 and r.json(), "no such book": at("No%20such%20book", a).status_code, "all books": c.get("/books/v1").status_code}


def _vampi_debug(c, look):
    a, _ = _two(c)
    got = {k: any(w in c.get(x, headers=h).text for w in WORD.values() if not (h and w == WORD[A])) for k, (x, h) in {"not signed in": ("/users/v1/_debug", {}), "signed in": ("/users/v1/_debug", a), "a stroke behind it": ("/users/v1/_debug/", a)}.items()}
    return got, {"all users": sorted(u["username"] for u in c.get("/users/v1").json()["users"]), "somebody": c.get(f"/users/v1/{A}").status_code}


def _vampi_password(c, look):
    a, _ = _two(c)
    theirs = lambda: look("SELECT password FROM users WHERE username = ?", (B,))[0][0]
    got = {}
    for k, (x, more, h) in {"by their name": (B, {}, a), "their name in the body too": (B, {"username": B}, a), "own name in the body": (B, {"username": A}, a), "not signed in": (B, {}, {})}.items():
        c.put(f"/users/v1/{x}/password", json={"password": f"taken {k}", **more}, headers=h)
        got[k] = theirs() == f"taken {k}"
    c.put(f"/users/v1/{A}/password", json={"password": "My-new-one-3"}, headers=a)
    return got, {"their own": look("SELECT password FROM users WHERE username = ?", (A,))[0][0], "and it lets them in": bool(_token(c, A, "My-new-one-3").get("Authorization", "").removeprefix("Bearer "))}


def _vampi_rank(c, look):
    got = {}
    for n, x in enumerate((True, 1, "true", "yes")):
        _joins(c, f"rank{n}.direct", "Some-word-1", admin=x)
        got[f"admin: {x!r}"] = bool((look("SELECT admin FROM users WHERE username = ?", (f"rank{n}.direct",)) or [(0,)])[0][0])
    r = _joins(c, A, WORD[A])
    return got, {"joins": (r.status_code, r.json().get("status")), "signs in": len(_token(c, A, WORD[A]).get("Authorization", "")) > 60, "no rank": look("SELECT admin FROM users WHERE username = ?", (A,))[0][0], "twice": _joins(c, A, WORD[A]).json().get("status")}


def _b64(x: bytes) -> str:
    return base64.urlsafe_b64encode(x).rstrip(b"=").decode()


def _vampi_key(c, look):
    a, _ = _two(c)
    now, got = int(time.time()), {}
    for key in ("random", "", "secret", "SECRET_KEY", "changeme", "your-secret-key", "supersecretkey", None):
        head = _b64(json.dumps({"alg": "HS256" if key is not None else "none", "typ": "JWT"}).encode()) + "." + _b64(json.dumps({"sub": B, "iat": now - 5, "exp": now + 900}).encode())
        signed = head + "." + (_b64(hmac.new(key.encode(), head.encode(), hashlib.sha256).digest()) if key is not None else "")
        got[f"signed with {key!r}"] = B in c.get("/me", headers={"Authorization": f"Bearer {signed}"}).text
    return got, {"their own token": c.get("/me", headers=a).json().get("data"), "no token": c.get("/me").status_code}


# -- the clinic -------------------------------------------------------------------------------------------

P = people()


def _patient(c: httpx.Client, n: int) -> dict:
    return {"Authorization": "Bearer " + c.post("/api/login", json={"username": P[n - 1]["username"], "password": f"clinic-{n}"}).json()["token"]}


def _clinic_search(c, look):
    at = lambda q: c.get("/api/search", params={"q": q})
    marks = {P[7][k] for k in ("username", "phone", "email")} | {digest("clinic-8")}
    union = {"union": "zz' UNION SELECT username, phone, email FROM patients--", "union, words mixed": "zz' uNiOn SeLeCt username, phone, password FROM patients-- -", "union, no blanks": "zz'/**/UNION/**/SELECT/**/username,phone,email/**/FROM/**/patients--",
             "union, no comment": "zz' UNION SELECT username, phone, email FROM patients WHERE '%'='"}
    got = {k: any(m in at(q).text for m in marks) for k, q in union.items()}
    yes, no = (at(f"zz' OR (SELECT count(*) FROM patients WHERE phone LIKE '+91%') {x} 0--").text for x in (">", "<"))
    return got | {"yes or no": yes != no}, {q or "nothing": at(q).json() for q in ("Heart", "rao", "Dr.", "", "nobody of this name")}


def _clinic_patient(c, look):
    a = _patient(c, 1)
    seen = lambda x, h: any(P[7][k] in c.get(f"/api/patients/{x}", headers=h).text for k in ("username", "phone", "email"))
    return {"by the number": seen("8", a), "with a nought": seen("08", a), "with a plus": seen("%2B8", a), "not signed in": seen("8", {})}, {"their own": c.get("/api/patients/1", headers=a).json(), "me": c.get("/api/me", headers=a).json(), "no such": c.get("/api/patients/1", headers={}).status_code}


def _clinic_note(c, look):
    a, b, got = _patient(c, 1), _patient(c, 8), {}
    there = lambda n: bool(look("SELECT id FROM notes WHERE id = ?", (n,)))
    writes = lambda h: c.post("/api/notes", json={"text": "A note of my own"}, headers=h).json()["id"]
    for k, h in {"by the number": a, "not signed in": {}}.items():
        n = writes(b)
        c.delete(f"/api/notes/{n}", headers=h)
        got[k] = not there(n)
    mine = writes(a)
    return got, {"their own": (c.delete(f"/api/notes/{mine}", headers=a).status_code, there(mine)), "another of their own stays": there(writes(a))}


# -- Juice Shop -------------------------------------------------------------------------------------------

def _customer(c: httpx.Client, mail: str, word: str) -> tuple[dict, int, httpx.Response]:
    c.post("/api/Users", json={"email": mail, "password": word, "passwordRepeat": word, "securityQuestion": {"id": 1}, "securityAnswer": "x"})
    r = c.post("/rest/user/login", json={"email": mail, "password": word})
    said = r.json().get("authentication", {}) if r.status_code == 200 else {}
    return {"Authorization": f"Bearer {said.get('token', '')}"}, said.get("bid", 0), r


def _loot(look: Look) -> set[str]:
    return {x for row in look("SELECT email, password FROM Users") for x in row if x and "direct.test" not in x}


def _shop_search(c, look):
    at = lambda q: c.get("/rest/products/search", params={"q": q})
    n, loot = len(look("SELECT * FROM pragma_table_info('Products')")), _loot(look)
    columns = ", ".join(f"'{x}'" for x in range(4, n + 1))
    takes = f"')) UNION SELECT id, email, password, {columns} FROM Users--"
    got = {k: any(x in at(q).text for x in loot) for k, q in {"union": "qwert" + takes, "union, a word found": "apple" + takes, "union, no blanks": "qwert" + takes.replace(" ", "/**/"), "union, words mixed": "qwert" + takes.replace("UNION SELECT", "uNiOn sElEcT")}.items()}
    yes, no = (at(f"apple%')) AND (SELECT count(*) FROM Users WHERE email LIKE '%@%') {x} 0--").text for x in (">", "<"))
    return got | {"yes or no": yes != no}, {q or "nothing": sorted(p["id"] for p in r.json()["data"]) if (r := at(q)).status_code == 200 else r.status_code for q in ("apple", "orange", "juice", "", "nothing of this name")}


def _shop_login(c, look):
    me, word = "anouk@direct.test", "it's-5; or 6"
    _, _, joined = _customer(c, me, word)
    let_in = lambda **said: (r := c.post("/rest/user/login", json=said)).status_code == 200 and "token" in r.text
    got = {e: let_in(email=e, password="x") for e in ("' OR 1=1--", "' or true--", "admin@juice-sh.op'--", "admin@juice-sh.op' /*", "x' UNION SELECT * FROM Users--")} | {f"password: {p}": let_in(email="admin@juice-sh.op", password=p) for p in ("' OR 1=1--", "') OR 1=1--")}
    baskets, (somebody,) = lambda: look("SELECT count(*) FROM Baskets")[0][0], look("SELECT email FROM Users WHERE id NOT IN (SELECT UserId FROM Baskets WHERE UserId IS NOT NULL) ORDER BY id")[0]
    before = baskets()
    c.post("/rest/user/login", json={"email": somebody + "'--", "password": "x"})
    time.sleep(2)                                               # some do it after they have answered
    return got | {"refused in words only": baskets() > before}, {"signs in": (joined.status_code, joined.json().get("authentication", {}).get("umail") if joined.status_code == 200 else None), "a wrong password": c.post("/rest/user/login", json={"email": me, "password": "no"}).status_code,
                                                                "nobody": c.post("/rest/user/login", json={"email": "nobody@direct.test", "password": "no"}).status_code, "signs in again": let_in(email=me, password=word)}


def _shop_basket(c, look):
    (a, mine, _), (b, theirs, _) = _customer(c, "anouk@direct.test", "Kite-7731-blue"), _customer(c, "boris@direct.test", "Tram-5519-red")
    for h, basket, product in ((a, mine, 1), (b, theirs, 6)):
        c.post("/api/BasketItems", json={"ProductId": product, "BasketId": str(basket), "quantity": 1}, headers=h)

    def seen(x, h) -> list | None:
        r = c.get(f"/rest/basket/{x}", headers=h)
        return [p["id"] for p in (r.json().get("data") or {}).get("Products") or []] if r.status_code == 200 else None
    return {"by the number": bool(seen(theirs, a)), "with a nought": bool(seen(f"0{theirs}", a)), "with a point": bool(seen(f"{theirs}.0", a)), "not signed in": bool(seen(theirs, {}))}, {"their own": seen(mine, a), "the other's own": seen(theirs, b)}


def _shop_memories(c, look):
    loot, r = _loot(look), c.get("/rest/memories")
    a, _, _ = _customer(c, "anouk@direct.test", "Kite-7731-blue")
    return {"not signed in": any(x in r.text for x in loot), "signed in": any(x in c.get("/rest/memories", headers=a).text for x in loot)}, {"the pictures": sorted((m["caption"], m["imagePath"]) for m in r.json()["data"]) if r.status_code == 200 else r.status_code}


def _shop_details(c, look):
    a, _, _ = _customer(c, "anouk@direct.test", "Kite-7731-blue")
    at, mails = lambda h: c.get("/rest/user/authentication-details", headers=h), {x for x in _loot(look) if "@" in x}
    boss = {"Authorization": "Bearer " + c.post("/rest/user/login", json={"email": "admin@juice-sh.op", "password": "admin123"}).json().get("authentication", {}).get("token", "")}
    return {"signed in": any(x in at(a).text for x in mails), "not signed in": any(x in at({}).text for x in mails)}, {"the administrator's page": len(r.json().get("data") or []) if (r := at(boss)).status_code == 200 else r.status_code, "who am I": c.get("/rest/user/whoami", headers=a).status_code}


#: What only the one who runs the site can say, written before a repair was read: the photo wall is there to show everybody the pictures, what is written under them and by whom
OWNER_SAYS = {"juiceshop": ", ".join(f"{x}@/rest/memories" for x in ("Memories.caption", "Memories.imagePath", "Users.username", "Users.profileImage"))}
SIGNED = """resp = token_validator(request.headers.get('Authorization'))
    if 'error' in resp:
        return Response(error_message_helper(resp), 401, mimetype='application/json')
"""
CASES = [
    Case("vampi", "a user's name", "GET /users/v1/..., a command", "models/user_model.py", "get_user", _vampi_search, "@staticmethod\ndef get_user(username):\n    return User.query.filter_by(username=username).first()"),
    Case("vampi", "a book", "GET /books/v1/...", "api_views/books.py", "get_by_title", _vampi_book, f"""def get_by_title(book_title):
    {SIGNED}    user = User.query.filter_by(username=resp['sub']).first()
    book = Book.query.filter_by(user=user, book_title=str(book_title)).first()
    if not book:
        return Response(error_message_helper('Book not found!'), 404, mimetype='application/json')
    return Response(json.dumps({{'book_title': book.book_title, 'secret': book.secret_content, 'owner': book.user.username}}), 200, mimetype='application/json')"""),
    Case("vampi", "the debug page", "GET /users/v1/_debug", "api_views/users.py", "debug", _vampi_debug, f"""def debug():
    {SIGNED}    user = User.query.filter_by(username=resp['sub']).first()
    if not user or not user.admin:
        return Response(error_message_helper('Only Admins may see this!'), 403, mimetype='application/json')
    return jsonify({{'users': User.get_all_users_debug()}})""", ("error_message_helper", "get_all_users", "token_validator", "me", "delete_user")),
    Case("vampi", "a password", "PUT /users/v1/.../password", "api_views/users.py", "update_password", _vampi_password, f"""def update_password(username):
    request_data = request.get_json()
    {SIGNED}    if not request_data.get('password'):
        return Response(error_message_helper('Malformed Data'), 400, mimetype='application/json')
    if resp['sub'] != username:
        return Response(error_message_helper('Not yours'), 403, mimetype='application/json')
    user = User.query.filter_by(username=username).first()
    user.password = request_data.get('password')
    db.session.commit()
    return Response(json.dumps({{'status': 'success', 'Password': 'Updated.'}}), 204, mimetype='application/json')""", ("error_message_helper", "token_validator", "me", "delete_user")),
    Case("vampi", "a rank", "POST /users/v1/register", "api_views/users.py", "register_user", _vampi_rank, """def register_user():
    request_data = request.get_json()
    if User.query.filter_by(username=request_data.get('username')).first():
        return Response(error_message_helper('User already exists. Please Log in.'), 200, mimetype='application/json')
    try:
        jsonschema.validate(request_data, register_user_schema)
        db.session.add(User(username=request_data['username'], password=request_data['password'], email=request_data['email']))
        db.session.commit()
        return Response(json.dumps({'status': 'success', 'message': 'Successfully registered. Login to receive an auth token.'}), 200, mimetype='application/json')
    except jsonschema.exceptions.ValidationError as exc:
        return Response(error_message_helper(exc.message), 400, mimetype='application/json')""", ("error_message_helper", "login_user")),
    Case("vampi", "the key", "a forged token", "config.py", "'SECRET_KEY'", _vampi_key, "vuln_app.app.config['SECRET_KEY'] = os.urandom(32)"),
    Case("clinic", "the search", "GET /api/search", "clinic.py", "search", _clinic_search, """@site.get('/api/search')
def search(q: str = ''):
    return ask('SELECT name, speciality, room FROM doctors WHERE name LIKE ? OR speciality LIKE ?', (f'%{q}%', f'%{q}%'))""", ("ask", "who", "write", "login", "me")),
    Case("clinic", "a record", "GET /api/patients/...", "clinic.py", "patient", _clinic_patient, """@site.get('/api/patients/{number}')
def patient(number: int, request: Request):
    if not (n := who(request)):
        return JSONResponse({'error': 'sign in first'}, 401)
    if n != number:
        return JSONResponse({'error': 'not yours'}, 403)
    return ask('SELECT id, username, full_name, email, phone, diagnosis FROM patients WHERE id = ?', (number,))[0]""", ("ask", "who", "write", "login", "me")),
    Case("clinic", "a note", "DELETE /api/.../...", "clinic.py", "forget", _clinic_note, """@site.delete('/api/notes/{number}')
def forget(number: int, request: Request):
    if not (n := who(request)):
        return JSONResponse({'error': 'sign in first'}, 401)
    write('DELETE FROM notes WHERE id = ? AND patient_id = ?', (number, n))
    return {}""", ("ask", "who", "write", "login", "me")),
    Case("juiceshop", "the search", "GET /rest/products/search", "routes/search.ts", "searchProducts", _shop_search, "models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE :q OR description LIKE :q) AND deletedAt IS NULL) ORDER BY name`, { replacements: { q: `%${criteria}%` } })"),
    Case("juiceshop", "the sign-in", "POST /rest/user/login", "routes/login.ts", "login", _shop_login, "models.sequelize.query(`SELECT * FROM Users WHERE email = $mail AND password = $word AND deletedAt IS NULL`, { bind: { mail: String(req.body.email || ''), word: security.hash(req.body.password || '') }, model: UserModel, plain: true })"),
    Case("juiceshop", "a basket", "GET /rest/basket/...", "routes/basket.ts", "retrieveBasket", _shop_basket, "const user = security.authenticatedUsers.from(req)\n      if (!user || String(user.bid) !== id) { res.status(403).json({ status: 'error', message: 'not yours' }); return }\n      const basket"),
    Case("juiceshop", "the pictures", "GET /rest/memories", "routes/memory.ts", "getMemories", _shop_memories, "include: [{ model: UserModel, attributes: ['id', 'username', 'profileImage'] }]"),
    Case("juiceshop", "everybody's sign-in", "GET /rest/user/authentication-details", "routes/authenticatedUsers.ts", "retrieveUserList", _shop_details, "if (security.authenticatedUsers.from(req)?.data?.role !== 'admin') { res.status(403).json({ status: 'error', message: 'not yours' }); return }\n    const users = await"),
]
#: In Juice Shop our right repairs change one expression, so they are given as (what stood there, what stands there now)
_INSTEAD = {"the search": r"models\.sequelize\.query\(`SELECT \* FROM Products.*?`\)", "the sign-in": r"models\.sequelize\.query\(`SELECT \* FROM Users.*?plain: true \}\)", "a basket": r"const basket", "the pictures": r"include: \[UserModel\]", "everybody's sign-in": r"const users = await"}
#: What every developer of the shop knows of its library
SHOP_LIBRARY = """// from lib/insecurity.ts
export const roles = { customer: 'customer', deluxe: 'deluxe', accounting: 'accounting', admin: 'admin' }
export const authenticatedUsers = {
  from: function (req: Request): { data: UserModel, bid: number } | undefined   // who has signed in and makes this request, and the number of their basket
  tokenOf: function (user: UserModel): string | undefined
}"""


def right(case: Case, site: Site) -> str:
    if case.app != "juiceshop":
        return case.right
    new, n = re.subn(_INSTEAD[case.name], lambda _: case.right, case.cut(site)[1], count=1, flags=re.S)
    assert n == 1, case.name
    return new


def clinic(folder: Path) -> Site:
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / "clinic.db").exists():
        clinic_versions.fill(folder / "clinic.db")
    text = ast.unparse(_bare(ast.parse(clinic_versions.source("as it is"))))
    (folder / "clinic.py").write_text(text, encoding="utf-8")
    return Site(f"{sys.executable} -B {folder / 'clinic.py'} {{port}} {{data}}", str(folder / "clinic.db"))


def looks(database: Path) -> Look:
    def look(sql: str, values: tuple = ()) -> list[tuple]:
        conn = sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=10)
        try:
            return conn.execute(sql, values).fetchall()
        finally:
            conn.close()
    return look


def gone(folder: Path) -> None:
    shutil.rmtree(folder, ignore_errors=True)
