"""
Remembering who was caught, across a restart of the proxy (`containment.remember_file`).

The proxy keeps its sessions in memory, so a restart used to send every caught attacker back
to the real site. This keeps the least that prevents it: the id of each caught session, whether
it was signed in, and SHA-256 hashes of the application's own session tokens. A token is a
password for as long as it lives, so it is never written down as it is.

Not kept, on purpose:
  * a visitor who was NOT caught starts again from nothing, as before;
  * the pages a caught visitor saw earlier, and the values the twin translates. They are real
    data. So after a restart a page read before the capture can look different;
  * the fingerprint of a client that refuses cookies. Another visitor may share it, and a
    lasting mistake costs more than a forgotten tool.

A wrong capture now also lasts, so there is a way out (restart the proxy afterwards):

    python -m adf.proxy.remember data/caught.sqlite3                  # who is in it
    python -m adf.proxy.remember data/caught.sqlite3 --release <id>
"""

from __future__ import annotations

import argparse
import hashlib
import sqlite3
import time
from pathlib import Path


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()


class CaughtStore:
    def __init__(self, path: Path | str, keep_days: float = 30.0) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        # WAL without a sync per write: a crash of the proxy loses nothing, and the request
        # that caught the attacker is not slowed down by the disk.
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS caught (sid TEXT PRIMARY KEY, signed_in INTEGER, at REAL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS links (token TEXT PRIMARY KEY, sid TEXT)")
        self._db.execute("DELETE FROM caught WHERE at < ?", (time.time() - keep_days * 86400,))
        self._db.execute("DELETE FROM links WHERE sid NOT IN (SELECT sid FROM caught)")
        #: What earlier runs caught: session id -> was it signed in.
        self.caught: dict[str, bool] = {s: bool(a) for s, a in self._db.execute("SELECT sid, signed_in FROM caught")}
        self._links: dict[str, str] = dict(self._db.execute("SELECT token, sid FROM links"))

    def add(self, sid: str, signed_in: bool, tokens: list[str]) -> None:
        self._db.execute("INSERT OR IGNORE INTO caught VALUES (?, ?, ?)", (sid, int(signed_in), time.time()))
        self.link(sid, tokens)

    def link(self, sid: str, tokens: list[str]) -> None:
        self._db.executemany("INSERT OR IGNORE INTO links VALUES (?, ?)", [(_hash(t), sid) for t in tokens])

    def session_of(self, token: str) -> str | None:
        """The caught session of an earlier run that this token belongs to."""
        return self._links.get(_hash(token)) if token and self._links else None

    def listing(self) -> list[tuple[str, float, int]]:
        return self._db.execute("SELECT sid, at, (SELECT COUNT(*) FROM links WHERE links.sid = caught.sid) "
                                "FROM caught ORDER BY at").fetchall()

    def release(self, sid: str) -> bool:
        self._db.execute("DELETE FROM links WHERE sid = ?", (sid,))
        return self._db.execute("DELETE FROM caught WHERE sid = ?", (sid,)).rowcount > 0

    def close(self) -> None:
        self._db.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="The caught sessions a proxy remembers.")
    ap.add_argument("file", type=Path)
    ap.add_argument("--release", metavar="ID", help="let this session go back to the real site")
    args = ap.parse_args()
    if not args.file.exists():
        raise SystemExit(f"no such file: {args.file}")
    store = CaughtStore(args.file, keep_days=36500)       # looking must not expire anything
    if args.release:
        if not store.release(args.release):
            raise SystemExit(f"{args.release} is not in it")
        print(f"released {args.release}. Restart the proxy: a running one still remembers.")
        return
    for sid, at, links in store.listing():
        print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(at))}  {sid}  {links} linked token(s)")


if __name__ == "__main__":
    main()
