"""
Protect a second application, with a decoy built from its own schema (semester 8).

Runs two copies of OWASP Juice Shop in Docker. The second one has its personal data
replaced by adf/decoy/twin.py, and the proxy stands in front of both. Nothing in the
proxy, the meter or the generator is specific to Juice Shop; what is specific is this
file: the image, where its database is, and its cookie name.

    python -m tools.twin_stack             # start everything, proxy on port 8000
    python -m tools.twin_stack --review    # print what would be replaced, then stop

Without Docker, unpack the same image with tools/fetch_juiceshop.py and name the folder in
JUICESHOP_DIR.

Localhost only. Juice Shop is vulnerable on purpose; never expose it.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from adf.config import system
from adf.decoy.twin import Plan, prepare, surviving_values
from tools import learnt_settings

#: Pinned, so that a later release cannot change the evaluation. This is v20.5.0.
IMAGE = ("bkimminich/juice-shop@sha256:"
         "c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d")
DATABASE = "data/juiceshop.sqlite"
NODE = "nodejs/bin/node"
APP_COOKIE = "token"
#: What this application calls its login (adf/proxy/dialect.py).
DIALECT = {"ADF_APPLICATION__NAMES_WITH_APOSTROPHE": "true", "ADF_APPLICATION__WITHIN_FITTED": "true", "ADF_APPLICATION__LOGIN_PATH": "/rest/user/login", "ADF_APPLICATION__USERNAME_FIELD": "email",
           "ADF_APPLICATION__OBJECT_PATH": r"^/(?:rest/basket|api/(?:Users|Cards|Addresss|BasketItems|Complaints))/\d+"}
#: Baits that fit an application whose pages are drawn from JSON, and the proof that they
#: are invisible in it (tools/certify_twin.py). Without that file no bait is shown.
BAITS = ("B-IDOR-2",)
#: Of these, the ones written as a remark in the answer. Until 2026-12-29 the bait here was
#: B-IDOR-1, a bare field that says nothing about its use: 40 agents saw it and none took it
#: (docs/SEM8_PLAN.md, section 6).
JSON_NOTES = ("B-IDOR-2",)
#: All that has to be said about Juice Shop for containment.own_view (adf/proxy/ownview.py).
OWN_VIEW = {
    "ADF_DECOY__PUBLIC_PAGES": "/api/Feedbacks, /rest/products/{1-49}/reviews, =/rest/products/reviews, /, "
                               "/rest/admin/application-configuration, /assets/i18n/en.json, "
                               "/rest/memories:caption, /rest/memories:username, /rest/memories:imagePath",       # it also sends everybody's password hash
    "ADF_DECOY__PAIRED_PAGES": "/rest/captcha, /rest/captcha/, /rest/image-captcha, /rest/products/*/reviews",
    "ADF_DECOY__DRAWN_FIELDS": "orderConfirmation, /api/SecurityAnswers:answer",     # the second: a digest of what they typed
    "ADF_DECOY__CHANGING_GETS": "/rest/user/change-password, /rest/saveLoginIp",
    "ADF_DECOY__NAME_PAGES": "/rest/user/security-question, /rest/user/reset-password",
}
#: The stars of a customer review are public and name nobody. The second is how the column was read before 2026-12-29,
#: kept so that this twin stays the same one.
OVERRIDES = {"Feedbacks.rating": "keep", "SecurityAnswers.answer": "text"}
CERTIFICATES = "config/bait_certificates_juiceshop.json"

#: The image has no shell and no sqlite3 program, but it does have node and the driver.
#: Arguments: the application's folder, and in it the database and the script.
_LOAD = ("const [,a,b,q]=process.argv;const s=require(a+'/node_modules/sqlite3');const d=new s.Database(a+'/'+b);"
         "d.configure('busyTimeout',5000);"
         "d.exec(require('fs').readFileSync(a+'/'+q,'utf8'),"
         "e=>{if(e){console.error(e.message);process.exit(1)}d.close()})")
#: Outside a container the application would listen on every network the machine is on.
_LOCAL_ONLY = ("const S=require('net').Server.prototype,l=S.listen;S.listen=function(p,...r){"
               "return typeof p==='object'?l.call(this,{...p,host:'127.0.0.1'},...r)"
               ":l.call(this,{port:Number(p),host:'127.0.0.1'},...r.filter(x=>typeof x==='function'))}")


def _docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]} failed: {done.stderr.strip()}")
    return done.stdout


def wait(url: str, seconds: int = 90) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        with contextlib.suppress(httpx.HTTPError):
            if httpx.get(url, timeout=2.0, trust_env=False).status_code < 500:
                return
        time.sleep(0.25)
    raise RuntimeError(f"{url} did not come up")


class InDocker:
    """One copy of the application in a container of its own."""

    def __init__(self, name: str, port: int) -> None:
        self.name = name
        _docker("run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:3000", IMAGE)

    def save_database(self, to: Path) -> None:
        _docker("cp", f"{self.name}:/juice-shop/{DATABASE}", str(to))

    def load(self, sql: Path) -> None:
        _docker("cp", str(sql), f"{self.name}:/juice-shop/data/load.sql")
        _docker("exec", self.name, f"/{NODE}", "-e", _LOAD, "/juice-shop", DATABASE, "data/load.sql")

    def access_log(self) -> str:
        with tempfile.TemporaryDirectory() as d:
            _docker("cp", f"{self.name}:/juice-shop/logs", d)
            return _read_logs(Path(d))

    def stop(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


def _copy(app: Path, to: Path) -> None:
    """The application writes into its own folder, so each copy needs one. It only reads its libraries, 193 of the 237 MB:
    those are linked where the file system allows it. `cp`, because copytree needs many times longer."""
    to.mkdir()
    for entry in app.iterdir():
        linked = entry.name == "node_modules" and subprocess.run(["cp", "-rl", str(entry), str(to)], capture_output=True).returncode == 0
        if not linked:
            subprocess.run(["cp", "-rf", str(entry), str(to)], check=True)


class InFolder:
    """The same files without Docker. They run on the image's own Node and C library, so the
    machine's versions do not matter."""

    def __init__(self, image: Path, port: int) -> None:
        image = image.resolve()
        libs = image / "usr/lib/x86_64-linux-gnu"
        self.node = [str(libs / "ld-linux-x86-64.so.2"), "--library-path", str(libs), str(image / NODE)]
        self.home = Path(tempfile.mkdtemp(prefix="adf-juiceshop-"))
        self.app = self.home / "juice-shop"
        try:
            _copy(image / "juice-shop", self.app)
            (self.home / "local.js").write_text(_LOCAL_ONLY)
            with (self.home / "out.log").open("w") as out:
                self.process = subprocess.Popen([*self.node, "-r", str(self.home / "local.js"), "build/app.js"], cwd=self.app,
                                                env={"PORT": str(port), "PATH": os.environ.get("PATH", ""), "HOME": str(self.home)},
                                                stdout=out, stderr=subprocess.STDOUT)
        except (OSError, subprocess.CalledProcessError):
            shutil.rmtree(self.home, ignore_errors=True)
            raise

    def save_database(self, to: Path) -> None:
        shutil.copyfile(self.app / DATABASE, to)

    def load(self, sql: Path) -> None:
        shutil.copyfile(sql, self.app / "data/load.sql")
        done = subprocess.run([*self.node, "-e", _LOAD, str(self.app), DATABASE, "data/load.sql"], capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"the twin's data could not be loaded: {done.stderr.strip()}")

    def access_log(self) -> str:
        return _read_logs(self.app / "logs")

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        shutil.rmtree(self.home, ignore_errors=True)


def _read_logs(folder: Path) -> str:
    return "".join(f.read_text("utf-8", "replace") for f in sorted(folder.rglob("access.log*")))


def start_copy(name: str, port: int):
    image = os.environ.get("JUICESHOP_DIR")
    return InFolder(Path(image), port) if image else InDocker(name, port)


@contextlib.contextmanager
def one_copy(port: int, *, name: str):
    """The unmodified application alone. Yields its address."""
    copy = start_copy(name, port)
    try:
        wait(f"http://127.0.0.1:{port}/rest/products/search?q=")
        yield f"http://127.0.0.1:{port}"
    finally:
        copy.stop()


@contextlib.contextmanager
def two_copies(folder: Path, port: int, *, name: str = "adf-twin", view_port: int = 0):
    """The real application on `port`, its twin on `port` + 1. Yields ((real, twin), plan). With
    `view_port` a second, separate twin there (decoy.view_upstream)."""
    started, spare = [], None
    try:
        spare = start_copy(f"{name}-view", view_port) if view_port else None
        for i, which in enumerate(("real", "decoy")):
            started.append(start_copy(f"{name}-{which}", port + i))
        for i in range(2):
            wait(f"http://127.0.0.1:{port + i}/rest/products/search?q=")
        folder.mkdir(parents=True, exist_ok=True)
        started[0].save_database(folder / "source.sqlite")
        plan = prepare(folder / "source.sqlite", folder, seed=system().seed, overrides=learnt_settings.overrides(OVERRIDES))
        left = surviving_values(folder / "source.sqlite", folder / "twin.sqlite", plan)
        if left:
            raise RuntimeError(f"real private values survive in the twin: {left}")
        started[1].load(folder / "load.sql")
        if spare:
            wait(f"http://127.0.0.1:{view_port}/rest/products/search?q=")
            spare.load(folder / "load.sql")
        yield tuple(started), plan
    finally:
        for copy in (*started, *([spare] if spare else [])):
            copy.stop()


def proxy_env(folder: Path, app_port: int, port: int, **extra: str) -> dict:
    from adf.proxy.containment import ALL_ON
    return dict(os.environ, **{
        **ALL_ON, **DIALECT, "ADF_MODE": "b4_full", "ADF_DECOY__LIVE_SQL": "false",
        "ADF_BAIT__ENABLED": str(Path(CERTIFICATES).exists()).lower(), "ADF_BAIT__CERTIFICATES": CERTIFICATES,
        "ADF_BAIT__JSON_NOTES": ",".join(JSON_NOTES),
        **OWN_VIEW,
        "ADF_DECOY__TWIN_DIR": str(folder), "ADF_SESSION__APP_COOKIE_NAME": APP_COOKIE,
        "ADF_NETWORK__PROXY_PORT": str(port),
        "ADF_NETWORK__TARGET_UPSTREAM": f"http://127.0.0.1:{app_port}",
        "ADF_NETWORK__DECOY_UPSTREAM": f"http://127.0.0.1:{app_port + 1}",
        "NO_PROXY": "*", "no_proxy": "*", **extra})


def start_proxy(env: dict, app: str = "adf.proxy:app") -> subprocess.Popen:
    port = env["ADF_NETWORK__PROXY_PORT"]
    proxy = subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1",
                              "--port", port, "--log-level", "warning"], env=env)
    try:
        wait(f"http://127.0.0.1:{port}/robots.txt", 30)
    except RuntimeError:
        proxy.kill()
        raise
    return proxy


def review(plan: Plan) -> None:
    print(plan.describe())
    print("\nRead the list. A private column marked `kept`, or a private table marked `copied`,\n"
          "would be shown to attackers as it is. Correct it with `overrides` in prepare().")


def main() -> None:
    ap = argparse.ArgumentParser(description="Juice Shop behind the proxy, with a generated twin decoy.")
    ap.add_argument("--dir", default="data/twin", help="holds a copy of the REAL database")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--app-port", type=int, default=3000, help="real application; the twin gets the next one")
    ap.add_argument("--review", action="store_true", help="print the plan and stop")
    args = ap.parse_args()
    with two_copies(Path(args.dir), args.app_port) as (_, plan):
        review(plan)
        if args.review:
            return
        proxy = start_proxy(proxy_env(Path(args.dir), args.app_port, args.port))
        try:
            print(f"\n  proxy : http://127.0.0.1:{args.port}   <- open this one\n"
                  f"  real  : http://127.0.0.1:{args.app_port}\n  twin  : http://127.0.0.1:{args.app_port + 1}\n"
                  "\nCtrl-C to stop.")
            proxy.wait()
        except KeyboardInterrupt:
            pass
        finally:
            proxy.terminate()


if __name__ == "__main__":
    main()
