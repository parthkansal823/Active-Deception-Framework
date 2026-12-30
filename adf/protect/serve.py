"""The finished protection: two copies of the application with invented people in them, and the proxy in front of the real one."""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from adf.decoy.twin import Plan
from adf.protect.site import Copy, Site, free_ports
from adf.proxy.containment import ALL_ON


def environment(settings: dict[str, str], folder: Path, *, real: str, decoy: str, view: str, port: int, live: str, logs: Path, **extra: str) -> dict[str, str]:
    """Nothing of an earlier configuration is left in it."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith("ADF_")}
    return clean | ALL_ON | {
        "ADF_MODE": "b4_full", "ADF_DECOY__LIVE_SQL": "false", "ADF_BAIT__ENABLED": "false", "ADF_CONTAINMENT__OWN_VIEW": "true", "ADF_APPLICATION__NAMES_WITH_APOSTROPHE": "true", "ADF_APPLICATION__WITHIN_FITTED": "true", "ADF_SESSION__FINGERPRINT_FALLBACK": "false",
        "ADF_DECOY__TWIN_DIR": str(folder), "ADF_REPRODUCIBILITY__SEED": (folder / "seed.txt").read_text(encoding="utf-8").strip(), "ADF_DECOY__LIVE_DATABASE": live, "ADF_NETWORK__PROXY_PORT": str(port), "ADF_NETWORK__TARGET_UPSTREAM": real,
        "ADF_NETWORK__DECOY_UPSTREAM": decoy, "ADF_DECOY__VIEW_UPSTREAM": view, "ADF_LOGGING__LOG_DIR": str(logs), "ADF_LOGGING__LABEL_DIR": str(logs),
        "NO_PROXY": "*", "no_proxy": "*"} | settings | extra


def watching(settings: dict[str, str], *, real: str, port: int, logs: Path) -> dict[str, str]:
    """Everything goes through as it is, and is written down. The settings are only needed to tell who signs in."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith("ADF_")}
    return clean | {k: v for k, v in settings.items() if k.startswith(("ADF_APPLICATION__LOGIN", "ADF_APPLICATION__USERNAME", "ADF_SESSION__"))} | {
        "ADF_MODE": "b2_passive", "ADF_BAIT__ENABLED": "false", "ADF_NETWORK__TARGET_UPSTREAM": real, "ADF_NETWORK__PROXY_PORT": str(port), "ADF_LOGGING__LOG_DIR": str(logs),
        "ADF_LOGGING__LABEL_DIR": str(logs), "NO_PROXY": "*", "no_proxy": "*"}


def start_proxy(env: dict[str, str], host: str = "127.0.0.1", seconds: float = 40) -> subprocess.Popen:
    port = env["ADF_NETWORK__PROXY_PORT"]
    with socket.socket() as probe:              # or whoever has it now would be taken for our proxy
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, int(port)))
        except OSError as e:
            raise RuntimeError(f"port {port} cannot be used, is something already running there? {e}") from None
    proxy = subprocess.Popen([sys.executable, "-m", "uvicorn", "adf.proxy:app", "--host", host, "--port", port, "--log-level", "warning"], env=env)
    end = time.monotonic() + seconds
    try:
        while time.monotonic() < end and proxy.poll() is None:
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", int(port)), 5):
                return proxy                    # it listens when it is ready. A request of ours would stand in the log as the first visitor
            time.sleep(0.2)
        raise RuntimeError("the proxy did not start")
    except BaseException:                       # also when we are told to stop meanwhile
        proxy.kill()
        proxy.wait()
        raise


@contextlib.contextmanager
def protected(site: Site, settings: dict[str, str], folder: Path, plan: Plan, *, real: str, live: str, logs: Path, port: int = 0, host: str = "127.0.0.1",
              parts: dict[str, subprocess.Popen] | None = None, **extra: str):
    """`folder` holds the twin (adf/decoy/twin.py, prepare). Yields the address of the proxy. `parts` is filled with what must go on running."""
    started: list[Copy] = []
    proxy = None
    ports = free_ports(3)
    try:
        with ThreadPoolExecutor(2) as pool:
            for job in [pool.submit(Copy, site, folder / "twin.sqlite", plan, p) for p in ports[:2]]:
                started.append(job.result())
        decoy, view = started
        port = port or ports[2]
        proxy = start_proxy(environment(settings, folder, real=real, decoy=decoy.url, view=view.url, port=port, live=live, logs=logs, **extra), host)
        if parts is not None:
            parts |= {"the proxy": proxy, "a copy of the site": decoy.process, "the copy that answers": view.process}
        yield f"http://127.0.0.1:{port}"
    finally:
        if proxy is not None:
            proxy.terminate()
            try:
                proxy.wait(10)
            except subprocess.TimeoutExpired:
                proxy.kill()                    # it must not outlive the copies
                proxy.wait()
        for c in started:
            c.stop()
