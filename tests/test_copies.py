"""A copy of the application: small, gone when its maker is, and silent when there is no room for it."""

from __future__ import annotations

import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from adf.decoy import twin
from adf.protect import __main__ as cli
from adf.protect import site as S

NOTHING = twin.Plan(identity="", tables={})
START = f"{sys.executable} -B -m http.server {{port}} --bind 127.0.0.1"


@pytest.fixture
def app(tmp_path):
    """Its packages lie one folder further in, as Juice Shop's do here."""
    for name, text in (("shop/node_modules/big/index.js", "x" * 1000), ("shop/server.js", "listen"), ("shop/data/static/node_modules/small.js", "y"), ("notes/today.txt", "a day")):
        (tmp_path / "app" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / name).write_text(text)
    os.utime(tmp_path / "app/shop", (1_700_000_000, 1_700_000_000))
    sqlite3.connect(tmp_path / "app/shop/shop.db").close()
    return S.Site(START, str(tmp_path / "app/shop/shop.db"), str(tmp_path / "app"))


def test_what_is_only_read_is_linked_wherever_it_lies(app):
    copy = S.Copy(app, Path(app.database), NOTHING, S.free_ports(1)[0])
    try:
        same = lambda name: (copy.data / name).stat().st_ino == (Path(app.folder) / name).stat().st_ino
        assert same("shop/node_modules/big/index.js") and same("shop/data/static/node_modules/small.js")
        assert not same("shop/server.js") and not same("notes/today.txt") and (copy.data / "shop/server.js").read_text() == "listen"
        assert int((copy.data / "shop").stat().st_mtime) >= 1_700_000_000 and (copy.data / "shop/shop.db").exists()
    finally:
        copy.stop()
    assert not copy.home.exists() and (Path(app.folder) / "shop/node_modules/big/index.js").exists()


@pytest.mark.skipif(S.fcntl is None, reason="only where a lock tells whether the maker is still at work")
def test_whoever_is_killed_leaves_nothing_behind_for_long(app, tmp_path, monkeypatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", None)
    code = ("import sys, time\nfrom pathlib import Path\nfrom adf.decoy import twin\nfrom adf.protect.site import Copy, Site, free_ports\n"
            f"c = Copy(Site({START!r}, {app.database!r}, {app.folder!r}), Path({app.database!r}), twin.Plan(identity='', tables={{}}), free_ports(1)[0])\nprint(c.home, c.process.pid, flush=True)\ntime.sleep(60)\n")
    maker = subprocess.Popen([sys.executable, "-B", "-c", code], stdout=subprocess.PIPE, text=True, cwd=Path(__file__).parent.parent)
    mine = None
    try:
        home, pid = maker.stdout.readline().split()
        assert S.left_behind() == [] and Path(home).exists(), "its maker is at work"
        mine = S.Copy(app, Path(app.database), NOTHING, S.free_ports(1)[0])
        maker.send_signal(signal.SIGKILL)
        maker.wait(10)
        assert Path(home).exists() and Path(f"/proc/{pid}").exists(), "killed, and its application goes on"
        assert S.left_behind() == [home] and not Path(home).exists() and mine.home.exists()
        for _ in range(50):
            if not Path(f"/proc/{pid}").exists() or Path(f"/proc/{pid}/stat").read_text().split(")")[1].split()[0] == "Z":
                break
            time.sleep(0.1)
        else:
            raise AssertionError("the application of a copy that is gone is still running")
    finally:
        maker.kill()
        if mine:
            mine.stop()


def test_a_folder_without_a_lock_is_left_alone(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    (tmp_path / "adf-copy-of-an-older-version").mkdir()
    (tmp_path / "adf-copy-just-begun").mkdir()
    (tmp_path / "adf-copy-just-begun/maker.new").touch()
    assert S.left_behind() == [] and len(list(tmp_path.iterdir())) == 2


def test_with_a_full_disk_nothing_is_said(app, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "t"))
    (tmp_path / "t").mkdir()
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=S.ROOM - 1))
    with pytest.raises(S.NoRoom, match="299 MB"):
        S.Copy(app, Path(app.database), NOTHING, S.free_ports(1)[0])
    assert list((tmp_path / "t").iterdir()) == []
    monkeypatch.setattr(cli, "try_again", lambda *a: S.room())
    (tmp_path / "tests.json").touch()
    monkeypatch.setattr(sys, "argv", ["x", "retest", "--holes", str(tmp_path), "--start", START, "--inside", "shop.db"])
    assert cli.main() == 3 and "nothing is said" in capsys.readouterr().err
