"""
One clock for everybody: an answer leaves when the page is due, whoever has given it.

The decoy and the application are two processes, and one of them is always a little quicker. Half a millisecond on a page that takes five is nothing
to a person, and one request was enough to tell the two apart in 88% of cases (docs/SEM8_PLAN.md, reported run of 2026-12-30). Making both equally fast
is hopeless. Making both equally late is not: predictive mitigation (Askarov, Zhang and Myers, "Predictive black-box mitigation of timing channels", CCS 2010).

The proxy keeps how long each kind of page has taken lately, from both sides together, and says when such a page is due: the time that nearly all of them needed.
What is ready earlier waits. What is later leaves at the next of a few fixed steps, so that being late says little as well. Nothing here knows who answered.

It costs every visitor the difference between the usual time and nearly the longest. `most_ms` limits the wait, because whoever sends many slow requests moves the clock for others.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections import OrderedDict, deque

_NUMBER = re.compile(r"\d+|[0-9a-f]{8}-[0-9a-f-]{27}", re.I)


class Clock:
    def __init__(self, *, share: float = 0.9, keep: int = 60, enough: int = 6, step: float = 1.25, most_ms: float = 40.0, kinds: int = 400) -> None:
        self.share, self.keep, self.enough, self.step, self.most, self.kinds = share, keep, enough, step, most_ms / 1000, kinds
        self._times: OrderedDict[str, deque[float]] = OrderedDict()
        self._all: deque[float] = deque(maxlen=keep)

    @staticmethod
    def kind(method: str, path: str) -> str:
        """Pages that do the same work. The query is left out: whoever asks chooses it."""
        return f"{method} {_NUMBER.sub('#', path)}"

    def due(self, kind: str) -> float:
        """Seconds after its arrival at which a request of this kind is answered."""
        times = self._times.get(kind, ())
        times = sorted(times if len(times) >= self.enough else self._all)
        return times[min(len(times) - 1, int(self.share * len(times)))] if times else 0.0

    def wait(self, kind: str, took: float) -> float:
        """How much longer to hold back an answer that is ready after `took` seconds; and remember it."""
        due = when = self.due(kind)
        while 0 < when < took:
            when *= self.step
        if kind not in self._times and len(self._times) >= self.kinds:
            self._times.popitem(last=False)             # somebody is making up addresses
        self._times.setdefault(kind, deque(maxlen=self.keep)).append(took)
        self._times.move_to_end(kind)
        self._all.append(took)
        return min(self.most, max(0.0, when - took)) if due else 0.0

    async def hold(self, kind: str, began: float) -> None:
        """`began` is a time.perf_counter()."""
        took = time.perf_counter() - began
        until = began + took + self.wait(kind, took)
        while (left := until - time.perf_counter()) > 0:
            # the loop's timer is as coarse as a millisecond, so the last bit is waited for in small steps
            await asyncio.sleep(left - 0.0015 if left > 0.002 else 0)
