"""
Who must not pay for what somebody else did (docs/PENTEST_REPORT.md, findings 3 to 6).

A LINK SOMEBODY ELSE PREPARED. Whoever gets a signed-in visitor to open `/search?q=<injection>` had them moved to the decoy, for good. The browser says that
another site sent them there (Sec-Fetch-Site). The answer to that one request still comes from the decoy if it has to, so nothing real leaves. The visitor stays where
they were. Whoever forges the header has gained nothing: such a request is answered with invented data as well, and after a few of them they count like any other.
Not seen: a link inside the site itself, or in a mail program, where the browser says "same-origin" or "none".

THE SAME BROWSER AND ADDRESS. With `session.fingerprint_fallback`, a visitor without cookies is judged together with whoever came before them with the same browser and
address. That is meant for tools that refuse cookies. They were also shown the pages that the other person had seen, and given that person's cookie.
"""

from __future__ import annotations

import copy

#: So many links of others are forgiven to one visitor.
FORGIVEN = 3
#: What a session is judged by. The rest is what it has been shown and what it has typed.
_JUDGED = ("automation", "malice", "request_index", "diverted", "bite_logodds", "prev_automation", "prev_malice", "announced")


def came_by_link(request) -> bool:
    sent = request.headers.get
    return request.method == "GET" and sent("sec-fetch-site", "") == "cross-site" and sent("sec-fetch-mode", "") == "navigate"


def rehearsal(state):
    """The same session, to see what becomes of it. Nothing that is decided about this one touches the other."""
    out = copy.copy(state)
    out.extractor, out.bait_exposures = copy.deepcopy(state.extractor), dict(state.bait_exposures)
    return out


def stranger(state):
    """Judged as this session, and knows nothing of what it was shown."""
    return type(state)(extractor=state.extractor, bait_exposures=state.bait_exposures, **{k: getattr(state, k) for k in _JUDGED})


def judged_as(state, other) -> None:
    for k in _JUDGED:
        setattr(state, k, getattr(other, k))
