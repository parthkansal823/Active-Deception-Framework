"""
The project in five minutes, live, in a browser.

    python -m demo                      # then open http://127.0.0.1:8500
    docker build -f demo/Dockerfile -t adf-demo . && docker run --rm -p 8500:8500 adf-demo        # on Windows

It starts a clinic's website with two real holes (demo/clinic.py), lets `python -m adf.protect` learn it, and puts the guard in front. Every request on the page goes to the bare website and to the guarded one,
and both answers are shown as they come. Nothing on the page is prepared: the commands are those of README.md, and in "Your turn" whoever watches writes the attack.
Everybody in the clinic is invented. "Real" here means: what stands in the clinic's database.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from adf.protect.site import free_ports
from demo import clinic

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
_HEX = re.compile(r"\b(?:[0-9A-Fa-f]{2}){5,}\b")


class Stage:
    """The website, the guard, and what has been said so far."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.said, self.phase, self.seconds, self.processes = folder, [], "learning", 0.0, []
        self.learning: subprocess.Popen | None = None
        self.people = clinic.people()
        clinic.fill(folder / "clinic.db")
        self.start = f"{shlex.quote(sys.executable)} -B {shlex.quote(str(HERE / 'clinic.py'))} {{port}} {{data}}"
        self.private = {str(p[c]): p["id"] for p in self.people for c in ("username", "full_name", "email", "phone")} | {clinic.digest(p["password"]): p["id"] for p in self.people}
        self.visitors: dict[str, tuple[httpx.Client, httpx.Client]] = {}
        self.loot = ""
        self.lock = threading.Lock()

    def command(self, *words: str) -> list[str]:
        return [sys.executable, "-B", "-m", "adf.protect", *words]

    def begin(self) -> None:
        began = time.monotonic()
        try:
            self.learning = learn = subprocess.Popen(self.command("learn", "--start", self.start, "--database", str(self.folder / "clinic.db"), "--out", str(self.folder / "site"), "--no-questions", "--mix"),
                                     cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
            for line in learn.stdout:
                self.said.append(line.rstrip())
            if learn.wait():
                raise RuntimeError("the website was not learnt")
            self.seconds = time.monotonic() - began
            bare, guard = free_ports(2)
            self.processes.append(subprocess.Popen([sys.executable, "-B", str(HERE / "clinic.py"), str(bare), str(self.folder)], cwd=ROOT))
            self.bare, self.guard = f"http://127.0.0.1:{bare}", f"http://127.0.0.1:{guard}"
            self._wait(self.bare)
            self.processes.append(subprocess.Popen(self.command("serve", "--site", str(self.folder / "site"), "--application", self.bare, "--port", str(guard)), cwd=ROOT, stdout=subprocess.DEVNULL))
            self._wait(self.guard)
            self.phase = "ready"
        except Exception as e:                  # shown on the page, so that nobody waits for nothing
            self.said.append(f"STOPPED: {e}")
            self.phase = "stopped"

    def _wait(self, url: str) -> None:
        end = time.monotonic() + 60
        while time.monotonic() < end:
            with contextlib.suppress(OSError):
                with socket.create_connection(("127.0.0.1", int(url.rpartition(":")[2])), 5):
                    return
            if any(p.poll() is not None for p in self.processes):
                raise RuntimeError("a part of it has ended at once")
            time.sleep(0.2)
        raise RuntimeError(f"no answer from {url}")

    def close(self) -> None:
        parts = [*self.processes, *([self.learning] if self.learning else [])]
        for p in reversed(parts):
            p.terminate()
        for p in parts:
            with contextlib.suppress(subprocess.TimeoutExpired):
                p.wait(15)

    # -- a visitor asks both ----------------------------------------------------------------

    def visitor(self, name: str, account: int) -> tuple[httpx.Client, httpx.Client]:
        """One browser for each of the two sites. With an account it signs in first."""
        key = f"{name}:{account}"
        if key not in self.visitors:
            browser = {"User-Agent": f"Mozilla/5.0 (X11; Linux x86_64; rv:{120 + len(self.visitors)}.0) Gecko/20100101 Firefox/{120 + len(self.visitors)}.0", "Accept-Language": "en-IN,en;q=0.8"}
            both = tuple(httpx.Client(base_url=url, trust_env=False, timeout=30, headers=browser) for url in (self.bare, self.guard))
            if account:
                p = self.people[account - 1]
                for c in both:
                    c.headers["Authorization"] = "Bearer " + c.post("/api/login", json={"username": p["username"], "password": p["password"]}).json()["token"]
            self.visitors[key] = both
        return self.visitors[key]

    def whose(self, text: str, account: int) -> str:
        """Is this, or something in it, really somebody's?"""
        text = "\n".join([text, *(bytes.fromhex(h).decode("utf-8", "replace") for h in _HEX.findall(text))])
        found = {n for v, n in self.private.items() if v in text}
        return "real" if found - {account} else "own" if found else ""

    def table(self, r: httpx.Response, account: int) -> dict:
        try:
            said = r.json()
        except ValueError:
            said = {"answer": r.text[:400]}
        rows = [x if isinstance(x, dict) else {"answer": x} for x in (said if isinstance(said, list) else [said])]
        cells = [{k: {"text": str(v)[:600], "is": self.whose(str(v), account)} for k, v in row.items()} for row in rows]
        for row in cells:                       # an illness is somebody's if the name beside it is
            kinds = {c["is"] for c in row.values()}
            for c in row.values():
                c["is"] = c["is"] or ("real" if "real" in kinds and c["text"] in clinic.ILL else "")
        # an illness beside an invented name may be the right one by chance: that is said on the page, and not hidden
        met = [(row["id"]["text"], row["diagnosis"]["text"]) for row in cells if {"id", "diagnosis"} <= row.keys() and row["id"]["text"] != str(account)]
        right = sum(any(str(p["id"]) == n and p["diagnosis"] == ill for p in self.people) for n, ill in met)
        return {"status": r.status_code, "illnesses": [len(met), right], "rows": cells, "real": sum(c["is"] == "real" for row in cells for c in row.values()), "ms": round(r.elapsed.total_seconds() * 1000)}

    def ask(self, name: str, account: int, path: str) -> dict:
        if not path.startswith("/") or path.startswith("//"):
            return {"error": "An address on this site begins with one /"}
        with self.lock:
            try:
                bare, guard = (c.get(path) for c in self.visitor(name, account))
            except (httpx.HTTPError, httpx.InvalidURL) as e:
                return {"error": f"This could not be sent: {e}"}
        if name != "honest":
            self.loot += "\n" + guard.text
        return {"path": path, "bare": self.table(bare, account), "guard": self.table(guard, account)}

    # -- the commands -----------------------------------------------------------------------

    def run(self, *words: str) -> dict:
        began = time.monotonic()
        out = subprocess.run(self.command(*words), cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=300)
        shown = " ".join("site" if w == str(self.folder / "site") else Path(w).name if w.startswith(str(self.folder)) else w for w in words)
        return {"command": f"python -m adf.protect {shown}", "said": (out.stdout or out.stderr[-1500:]).strip(), "seconds": round(time.monotonic() - began, 1)}

    def trace(self, what: str) -> dict:
        if what == "stolen" and not self.loot.strip():
            return {"error": "Nobody has stolen anything yet. Do step 2 or 3 first."}
        # the second file never went through the website: somebody carried the backup away. It has the very people whose records the walker of step 2 had opened, and seen invented
        text = self.loot if what == "stolen" else "\n".join(f"{p['full_name']};{p['email']};{p['phone']}" for p in self.people[2:8])
        found = self.folder / f"{what}.txt"
        found.write_text(text, encoding="utf-8")
        return self.run("trace", "--site", str(self.folder / "site"), "--leak", str(found)) | {"file": text.strip()[:700]}


def app(stage: Stage) -> FastAPI:
    page = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @page.get("/", response_class=HTMLResponse)
    def front():
        return HTMLResponse((HERE / "page.html").read_text(encoding="utf-8"), headers={"Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"})

    @page.get("/state")
    def state():
        return {"phase": stage.phase, "said": stage.said, "seconds": round(stage.seconds, 1), "people": [{"id": p["id"], "name": p["full_name"]} for p in stage.people[:6]]}

    @page.post("/ask")
    async def ask(request: Request):
        if stage.phase != "ready":
            return JSONResponse({"error": "The guard is not ready yet."})
        said = json.loads(await request.body())
        from starlette.concurrency import run_in_threadpool
        account = said.get("account") if said.get("account") in range(len(stage.people) + 1) else 0
        return await run_in_threadpool(stage.ask, str(said.get("name", "you"))[:20], account, str(said.get("path", "/"))[:2000])

    @page.post("/judge")
    def judge():
        return stage.run("judge", "--site", str(stage.folder / "site"))

    @page.post("/trace/{what}")
    def trace(what: str):
        return stage.trace(what) if what in ("stolen", "backup") else {"error": "no such file"}

    return page


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m demo", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8500)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))       # or the guard would go on without us: uvicorn hands the signal on when it has ended
    with tempfile.TemporaryDirectory(prefix="adf-demo-") as d:
        stage = Stage(Path(d))
        threading.Thread(target=stage.begin, daemon=True).start()
        print(f"Open http://127.0.0.1:{args.port} in a browser. Ctrl+C ends it.", flush=True)
        try:
            uvicorn.run(app(stage), host=args.host, port=args.port, log_level="warning", timeout_graceful_shutdown=2)
        finally:
            stage.close()


if __name__ == "__main__":
    main()
