"""
OWASP Juice Shop without Docker, for a machine that has none (a Kaggle notebook).

Downloads the same pinned image that tools/twin_stack.py runs, layer by layer from Docker
Hub, checks every file against its SHA-256, and unpacks the application, its Node and the
C library they were built for. The image is for 64-bit Linux on Intel or AMD.

    python -m tools.fetch_juiceshop /tmp/juiceshop      # 120 MB, half a minute
    JUICESHOP_DIR=/tmp/juiceshop python -m tools.twin_eval

Standard library only, no account needed.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

from tools.twin_stack import IMAGE

KEEP = ("juice-shop/", "nodejs/", "usr/lib/x86_64-linux-gnu/")
_KINDS = ", ".join(f"application/vnd.{k}+json" for k in (
    "oci.image.index.v1", "oci.image.manifest.v1", "docker.distribution.manifest.list.v2",
    "docker.distribution.manifest.v2"))


def _token(repo: str) -> str:
    with urllib.request.urlopen("https://auth.docker.io/token?service=registry.docker.io"
                                f"&scope=repository:{repo}:pull", timeout=30) as r:
        return json.load(r)["token"]


def _get(repo: str, token: str, kind: str, digest: str, to) -> None:
    """Into the open file `to`. Raises if what arrived is not what the digest names."""
    ask = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/{kind}/{digest}", headers={"Accept": _KINDS})
    ask.add_unredirected_header("Authorization", f"Bearer {token}")     # not for the storage it redirects to
    seen = hashlib.sha256()
    with urllib.request.urlopen(ask, timeout=60) as r:
        while part := r.read(1 << 20):
            seen.update(part)
            to.write(part)
    if f"sha256:{seen.hexdigest()}" != digest:
        raise RuntimeError(f"{digest} arrived damaged or changed")


def _fetch(repo: str, token: str, kind: str, digest: str):
    for attempt in range(4):
        out = tempfile.TemporaryFile()
        try:
            _get(repo, token, kind, digest, out)
            out.seek(0)
            return out
        except (OSError, RuntimeError):
            out.close()
            if attempt == 3:
                raise
            time.sleep(3 * (attempt + 1))


def unpack(layer, to: Path) -> None:
    with tarfile.open(fileobj=layer, mode="r:*") as tar:
        for m in tar:
            name = m.name.removeprefix("./")
            if name.startswith(KEEP) and "/.wh." not in name:
                tar.extract(m, to, filter="data")       # refuses anything that would land outside


def fetch(to: Path) -> Path:
    done = to / "complete"
    if done.exists() and done.read_text() == IMAGE:
        return to
    if to.exists() and any(to.iterdir()):
        raise SystemExit(f"{to} is not empty and does not hold a finished download: choose another folder")
    to.mkdir(parents=True, exist_ok=True)
    repo, digest = IMAGE.split("@")
    token = _token(repo)
    with _fetch(repo, token, "manifests", digest) as f:
        doc = json.load(f)
    if "manifests" in doc:
        digest = next(m["digest"] for m in doc["manifests"]
                      if (m["platform"]["os"], m["platform"]["architecture"]) == ("linux", "amd64"))
        with _fetch(repo, token, "manifests", digest) as f:
            doc = json.load(f)
    for layer in doc["layers"]:
        with _fetch(repo, token, "blobs", layer["digest"]) as f:
            unpack(f, to)
    done.write_text(IMAGE)
    return to


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m tools.fetch_juiceshop <empty folder>")
    began = time.time()
    print(f"Juice Shop is in {fetch(Path(sys.argv[1]))} ({time.time() - began:.0f}s)")
