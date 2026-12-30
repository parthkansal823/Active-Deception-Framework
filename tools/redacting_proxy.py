"""
The obvious alternative to own view (adf/proxy/ownview.py), built only to be compared with it: let the real application
answer, and black out what belongs to others. Not part of the product.

The principle is FlowWatcher's (Muthukumaran et al., CCS 2015), not its code. It is given more than FlowWatcher had: every
private value of the database from the start, not only what passed through the proxy, and own view's own way to tell
who a visitor is and what a page shows to everybody. The rules of the comparison are in docs/SEM8_PLAN.md.

    python -m tools.own_view_eval --redact        # starts this instead of adf.proxy:app
"""

from __future__ import annotations

import httpx

import adf.proxy.proxy as proxy_module
from adf.decoy.twin import _KEY, _any_of
from adf.proxy import app, multipart, ownview  # noqa: F401  (uvicorn looks for `app` here)

HIDDEN = "REDACTED"
#: What somebody typed is followed only from this length on, as in FlowWatcher (more than 4 letters). The first run had no
#: such limit, and the code of a language was hidden because somebody lives in a state of the same two letters.
SHORTEST = 5


class Redacting(ownview.OwnView):
    async def answer(self, request, body, state):
        """Own view still runs behind a change, only so that this proxy learns the same about who typed what."""
        await self._refresh()
        path = request.url.path
        changes = request.method not in ownview._READS or path in self.changing
        if changes:
            await super().answer(request, body, state)
        # who has just liked a review is public there at once (missing in the first run)
        if path in self.pages or f"={path}" in self._shows:
            await self._read([path] if path in self.pages else self.pages)
        real = getattr(request.state, "adf_real", None)
        if real is None:
            real = await self.proxy._forward(request, body, self.proxy.target_upstream, state)
        if isinstance(real, httpx.HTTPError):
            raise real
        return self.redacted(request, state, real), ""

    async def _everywhere(self, request, body, state, answers=None, first=None, tried=None):
        real, twin = await super()._everywhere(request, body, state, answers, first)
        request.state.adf_real = real
        return real, twin

    def for_copy(self, state, upstream, path, body):
        return path, body                       # the visitor sees the real application's own numbers

    def redacted(self, request, state, answer: httpx.Response) -> httpx.Response:
        twin, known = self.proxy.twin, self.known(request, state).values
        may = {k[1] if isinstance(k, tuple) else k for k in known}
        others = {value for _, value in twin.typed if len(value) >= SHORTEST} - may

        def hide(text: str) -> str:
            def one(m):
                v = m[0]
                name_of_a_field = v in twin._words and text[m.start() - 1:m.start()] == '"' and _KEY.match(text, m.end())
                return v if v in may or name_of_a_field else HIDDEN
            text = twin._real.sub(one, text)
            return _any_of(others).sub(HIDDEN, text) if others else text
        words = multipart.is_text(answer)
        content = hide(answer.text) if words else None
        if content == answer.text:
            content = None
        headers = [(k, hide(v) if k.lower() == "location" else v) for k, v in answer.headers.multi_items()
                   if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
        return httpx.Response(answer.status_code, headers=headers, request=answer.request,
                              content=answer.content if content is None else content.encode(answer.charset_encoding or "utf-8"))


proxy_module.OwnView = Redacting
