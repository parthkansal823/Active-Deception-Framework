"""
Telling somebody that an attacker was caught (`alerts.webhook`).

One JSON message per caught session, sent to the address in the config. It carries what an
analyst needs to find the session in the log and nothing the visitor typed: no query, no form,
no cookie, because a message leaves this system and the log does not. The `text` field is what
chat tools with incoming webhooks display.

It is sent beside the answer, never before it. A slow or dead receiver delays nobody and is
only a warning on the console: an alert must not become the thing that tells the attacker, or takes the site down.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

import httpx

_LOG = logging.getLogger("adf.alerts")


def message(*, session_id: str, request, requests_so_far: int, decision, signed_in: bool, refused: bool) -> dict:
    p = round(float(decision.p_attack), 4) if decision is not None else None
    reasons = [r.feature for r in decision.reason[:5]] if decision is not None else []
    path, client = request.url.path[:200], request.client.host if request.client else ""
    now = "refused from now on" if refused else "in the decoy from now on"
    return {
        "event": "attacker_caught", "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "session_id": session_id, "client": client, "user_agent": request.headers.get("user-agent", "")[:200],
        "method": request.method, "path": path, "request_number": requests_so_far, "signed_in": signed_in,
        "p_attack": p, "reasons": reasons, "outcome": "refused" if refused else "decoy",
        "text": f"Attacker caught at request {requests_so_far} ({request.method} {path}) from {client}, "
                f"p = {p}; {now}. Session {session_id}.",
    }


class Alerter:
    def __init__(self, webhook: str, timeout: float = 3.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.webhook, self.sent, self.failed = webhook, 0, 0
        self._client = httpx.AsyncClient(timeout=timeout, transport=transport)
        self._pending: set[asyncio.Task] = set()        # a task nobody holds may be dropped half-way

    def send(self, body: dict) -> None:
        task = asyncio.get_running_loop().create_task(self._post(body))
        self._pending.add(task)
        task.add_done_callback(self._pending.discard)

    async def _post(self, body: dict) -> None:
        try:
            (await self._client.post(self.webhook, json=body)).raise_for_status()
            self.sent += 1
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            self.failed += 1
            _LOG.warning("alert for session %s not delivered: %s", body.get("session_id"), type(exc).__name__)

    async def aclose(self) -> None:
        if self._pending:
            await asyncio.wait(self._pending, timeout=5)
        await self._client.aclose()
