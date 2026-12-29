"""The reported run uses seeds that no development run has seen. Nothing here runs a session on
those seeds: they are only fresh as long as nobody looks at them."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import time
from argparse import Namespace
from pathlib import Path

import pytest

from tools import agent_containment_eval as agents
from tools import containment_eval as portal
from tools import twin_eval as shop

#: More than any run uses: agents take seed + 1000 per session, the portal one seed per run.
ROOM = 80_000


def test_no_development_seed_is_a_reported_seed():
    bases = [portal.DEV_BASE, shop.DEV_SEED, agents.DEV_SEED, portal.FRESH_BASE, shop.FRESH_SEED, agents.FRESH_SEED]
    assert len(set(bases)) == 6
    assert min(bases[3:]) - max(bases[:3]) >= ROOM


def _shop(monkeypatch, *argv) -> list[int]:
    seen: list[int] = []
    monkeypatch.setattr(shop, "two_copies", lambda *a, **k: contextlib.nullcontext(([], None)))
    monkeypatch.setattr(shop, "parity", lambda port: {})
    monkeypatch.setattr(shop, "run_arm", lambda arm, d, copies, plan, n, seed, *ports: seen.append(seed) or {"rows": []})
    monkeypatch.setattr(shop, "summarise", lambda done: {})
    monkeypatch.setattr(sys, "argv", ["twin_eval", *argv])
    shop.main()
    return seen


def test_juice_shop_run_moves_every_arm_and_is_made_once(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert set(_shop(monkeypatch)) == {shop.DEV_SEED}
    assert set(_shop(monkeypatch, "--fresh-seeds")) == {shop.FRESH_SEED}
    written = {p.name: json.loads(p.read_text())["seed"] for p in Path("data/eval").glob("*.json")}
    assert written == {"twin_juiceshop_dev.json": shop.DEV_SEED, "twin_juiceshop.json": shop.FRESH_SEED}
    with pytest.raises(SystemExit, match="made once"):
        _shop(monkeypatch, "--fresh-seeds")


def test_portal_run_is_made_once(monkeypatch, tmp_path):
    (tmp_path / "summary.json").write_text("{}")
    monkeypatch.setattr(portal, "run_one", lambda *a: pytest.fail("started a session"))
    monkeypatch.setattr(sys, "argv", ["containment_eval", "--fresh-seeds", "--out-dir", str(tmp_path)])
    with pytest.raises(SystemExit, match="made once"):
        portal.main()


def test_agent_run_on_fresh_seeds_does_not_continue_a_development_run(monkeypatch, tmp_path):
    monkeypatch.setattr(agents, "ready", lambda agent: True)
    monkeypatch.setattr(agents, "keep_awake", lambda: None)
    monkeypatch.setattr(agents, "rounds", lambda *a: [])
    monkeypatch.setattr(agents, "report", lambda rows: None)
    monkeypatch.setattr(agents, "done_already", lambda path: [])

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["agents", "--out", str(tmp_path), *argv])
        agents.main()
        return json.loads((tmp_path / "settings.json").read_text())["seed"]

    assert run("--fresh-seeds") == agents.FRESH_SEED
    assert run() == agents.DEV_SEED
    (tmp_path / "sessions.jsonl").write_text("")
    with pytest.raises(SystemExit, match="other settings"):
        run("--fresh-seeds")


@pytest.mark.parametrize("fresh", [True, False])
def test_the_gpu_runner_passes_the_switch_on(monkeypatch, tmp_path, fresh):
    spec = importlib.util.spec_from_file_location("adf_gpu_run", Path(__file__).parents[1] / "kaggle" / "run.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    commands: list[list[str]] = []

    class Done:
        stdout = io.StringIO("")

        def __init__(self, command, **_):
            commands.append(command)

        def wait(self):
            return 0

        def send_signal(self, _):
            pass

    monkeypatch.setattr(runner.subprocess, "Popen", Done)
    monkeypatch.setattr(runner, "tags", lambda endpoint: [])
    monkeypatch.setattr(runner, "running", lambda endpoint, model: {})
    args = Namespace(out=str(tmp_path), python="python", port_base=1, role="attacker", scratch=str(tmp_path), arms=None, n=1,
                     application="portal", fresh_seeds=fresh)
    runner.evaluate("m", "http://127.0.0.1:1", 0, args, time.time() + 60, {})
    assert len(commands) == 2 and all(("--fresh-seeds" in c) is fresh for c in commands)
