"""
Protect a second application, with a decoy built from its own schema (semester 8).

Runs two copies of OWASP Juice Shop in Docker. The second one has its personal data
replaced by adf/decoy/twin.py, and the proxy stands in front of both. Nothing in the
proxy, the meter or the generator is specific to Juice Shop; what is specific is this
file: the image, where its database is, and its cookie name.

    python -m tools.twin_stack             # start everything, proxy on port 8000
    python -m tools.twin_stack --review    # print what would be replaced, then stop

Localhost only. Juice Shop is vulnerable on purpose; never expose it.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

from adf.config import system
from adf.decoy.twin import Plan, prepare, surviving_values

#: Pinned, so that a later release cannot change the evaluation. This is v20.5.0.
IMAGE = ("bkimminich/juice-shop@sha256:"
         "c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d")
DATABASE = "/juice-shop/data/juiceshop.sqlite"
NODE = "/nodejs/bin/node"
APP_COOKIE = "token"
#: What this application calls its login (adf/proxy/dialect.py).
DIALECT = {"ADF_APPLICATION__LOGIN_PATH": "/rest/user/login", "ADF_APPLICATION__USERNAME_FIELD": "email",
           "ADF_APPLICATION__OBJECT_PATH": r"^/(?:rest/basket|api/(?:Users|Cards|Addresss|BasketItems|Complaints))/\d+"}
#: Baits that fit an application whose pages are drawn from JSON, and the proof that they
#: are invisible in it (tools/certify_twin.py). Without that file no bait is shown.
BAITS = ("B-IDOR-1",)
CERTIFICATES = "config/bait_certificates_juiceshop.json"

#: The image has no shell and no sqlite3 program, but it does have node and the driver.
_LOAD = ("const s=require('/juice-shop/node_modules/sqlite3');const d=new s.Database(process.argv[1]);"
         "d.configure('busyTimeout',5000);"
         "d.exec(require('fs').readFileSync('/juice-shop/data/load.sql','utf8'),"
         "e=>{if(e){console.error(e.message);process.exit(1)}d.close()})")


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


@contextlib.contextmanager
def one_copy(port: int, *, name: str):
    """The unmodified application alone. Yields its address."""
    _docker("run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:3000", IMAGE)
    try:
        wait(f"http://127.0.0.1:{port}/rest/products/search?q=")
        yield f"http://127.0.0.1:{port}"
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@contextlib.contextmanager
def two_copies(folder: Path, port: int, *, name: str = "adf-twin"):
    """The real application on `port`, its twin on `port` + 1. Yields (names, plan)."""
    names = (f"{name}-real", f"{name}-decoy")
    started = []
    try:
        for i, n in enumerate(names):
            _docker("run", "-d", "--name", n, "-p", f"127.0.0.1:{port + i}:3000", IMAGE)
            started.append(n)
        for i in range(2):
            wait(f"http://127.0.0.1:{port + i}/rest/products/search?q=")
        folder.mkdir(parents=True, exist_ok=True)
        _docker("cp", f"{names[0]}:{DATABASE}", str(folder / "source.sqlite"))
        plan = prepare(folder / "source.sqlite", folder, seed=system().seed)
        left = surviving_values(folder / "source.sqlite", folder / "twin.sqlite", plan)
        if left:
            raise RuntimeError(f"real private values survive in the twin: {left}")
        _docker("cp", str(folder / "load.sql"), f"{names[1]}:/juice-shop/data/load.sql")
        _docker("exec", names[1], NODE, "-e", _LOAD, DATABASE)
        yield names, plan
    finally:
        for n in started:
            subprocess.run(["docker", "rm", "-f", n], capture_output=True)


def proxy_env(folder: Path, app_port: int, port: int, **extra: str) -> dict:
    from adf.proxy.containment import ALL_ON
    return dict(os.environ, **{
        **ALL_ON, **DIALECT, "ADF_MODE": "b4_full", "ADF_DECOY__LIVE_SQL": "false",
        "ADF_BAIT__ENABLED": str(Path(CERTIFICATES).exists()).lower(), "ADF_BAIT__CERTIFICATES": CERTIFICATES,
        "ADF_DECOY__TWIN_DIR": str(folder), "ADF_SESSION__APP_COOKIE_NAME": APP_COOKIE,
        "ADF_NETWORK__PROXY_PORT": str(port),
        "ADF_NETWORK__TARGET_UPSTREAM": f"http://127.0.0.1:{app_port}",
        "ADF_NETWORK__DECOY_UPSTREAM": f"http://127.0.0.1:{app_port + 1}",
        "NO_PROXY": "*", "no_proxy": "*", **extra})


def start_proxy(env: dict) -> subprocess.Popen:
    port = env["ADF_NETWORK__PROXY_PORT"]
    proxy = subprocess.Popen([sys.executable, "-m", "uvicorn", "adf.proxy:app", "--host", "127.0.0.1",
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
