"""
Telling somebody that an attacker was caught (`alerts.webhook`).

One JSON message per caught session, sent to the address in the config. It carries what an
analyst needs to find the session in the log and nothing the visitor typed: no query, no form,
no cookie, because a message leaves this system and the log does not. The `text` field is what
chat tools with incoming webhooks display, so it holds nothing the visitor chose: a request for
`/<!channel>` would otherwise ring everybody's phone, and a link in a path would arrive with this
system's name on it. The path and the browser's name have fields of their own, made harmless.

It is sent beside the answer, never before it. A slow or dead receiver delays nobody and is
only a warning on the console: an alert must not become the thing that tells the attacker, or takes the site down.
"""

from __future__ import annotations

import asyncio
import logging
import re
import urllib.parse
from datetime import datetime, timezone

import httpx

_LOG = logging.getLogger("adf.alerts")
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


def message(*, session_id: str, request, requests_so_far: int, decision, signed_in: bool, refused: bool) -> dict:
    p = round(float(decision.p_attack), 4) if decision is not None else None
    reasons = [r.feature for r in decision.reason[:5]] if decision is not None else []
    path = urllib.parse.quote(request.url.path, safe="/-._~")[:200]
    browser = re.sub(r"[^\w ./;:(),+-]", "?", request.headers.get("user-agent", ""))[:200]
    method = request.method if request.method in _METHODS else "other"
    client = request.client.host if request.client else ""
    now = "refused from now on" if refused else "in the decoy from now on"
    return {
        "event": "attacker_caught", "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "session_id": session_id, "client": client, "user_agent": browser,
        "method": method, "path": path, "request_number": requests_so_far, "signed_in": signed_in,
        "p_attack": p, "reasons": reasons, "outcome": "refused" if refused else "decoy",
        "text": f"Attacker caught at request {requests_so_far} from {client}, "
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
