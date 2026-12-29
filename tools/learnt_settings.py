"""The evaluations of own view with the settings `python -m adf.protect` has found, instead of those written by hand (tools/protect_eval.py).

`--learnt DIR` on own_view_eval, own_view_vampi and own_view_memos: nothing of the hand-written settings is left then, neither for the proxy nor
for the twin. Without it these functions change nothing."""

from __future__ import annotations

import os
from pathlib import Path

from adf.protect.learn import Learnt

_WHERE = "LEARNT_SETTINGS"


def use(folder: str) -> None:
    """For this process and those it starts."""
    if folder:
        os.environ[_WHERE] = str(Path(folder).resolve())


def _found() -> Learnt | None:
    return Learnt.load(Path(os.environ[_WHERE]) / "learnt.json") if os.environ.get(_WHERE) else None


def overrides(by_hand: dict[str, str]) -> dict[str, str]:
    learnt = _found()
    return by_hand if learnt is None else learnt.overrides


def settings(env: dict[str, str], *by_hand: dict[str, str], live: Path | str = "") -> dict[str, str]:
    learnt = _found()
    if learnt is None:
        return env
    gone = {k for d in by_hand for k in d} | {"ADF_SESSION__APP_COOKIE_NAME"}
    return {k: v for k, v in env.items() if k not in gone} | learnt.finish() | {"ADF_DECOY__LIVE_DATABASE": str(live)}
