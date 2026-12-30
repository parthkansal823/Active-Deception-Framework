"""
Containment: stopping the caught request, not only the next one.

THE GAP. The proxy forwarded a request to the real application, scored it, and used the
score to route the NEXT request. So the request that proved the attack was always
answered with real data: one `UNION SELECT` returned every password hash while the log
recorded `divert`. Recall counts that session as caught. The attacker already had the
table.

Two mechanisms close it, and they protect different things:

  SCORE BEFORE FORWARDING (`divert_is_certain`). Before the application sees a request,
  ask whether the policy would divert it WHATEVER the application answered. If so, it
  goes to the decoy and the payload never executes. This protects integrity as well as
  confidentiality, and costs no second round trip.

  WITHHOLDING (in `Proxy.handle`). Some decisions depend on the answer -- the error
  ratio needs an error. There the application has already run the request, but its
  response is still in the proxy's hands, so it is dropped and the decoy answers
  instead. This protects confidentiality only.

WHY THIS CANNOT ADD FALSE POSITIVES. The application's answer reaches the score in
exactly three ways: a 401, another error, or no error (`SessionFeatureExtractor`), and
reaches bait selection through its content type. `divert_is_certain` evaluates the
frozen policy under every combination and requires all of them to divert. The real
answer is one of those combinations, so the forward-first policy would have diverted on
this same request. Containment changes who answers it, never whether it is diverted.

A DECOY THAT DOES NOT ANSWER. The proxy used to ask the real application instead, so that an outage would not give
the decoy away. But a caught visitor chooses how long a request takes: one slow injection made the decoy miss its time
limit, and the next requests were answered with real data (found on 2026-12-30). With `closed_without_decoy` they get
a 503. It costs a visitor in the decoy the page, and nobody else anything; with own view everybody is in the decoy.

The argument assumes the time between the two scorings does not matter, which holds
while `w_automation` is 0 in config/costs.yaml (the timing features feed only that axis).
"""

from __future__ import annotations

import copy
import math

#: Environment overrides that switch the whole feature set on, for tools and the demo.
ALL_ON = {
    "ADF_CONTAINMENT__SCORE_BEFORE_FORWARD": "true",
    "ADF_CONTAINMENT__WITHHOLD_RESPONSE": "true",
    "ADF_CONTAINMENT__LINK_SESSIONS": "true",
    "ADF_CONTAINMENT__CLOSED_WITHOUT_DECOY": "true",
    "ADF_CONTAINMENT__ONE_CLOCK": "true",
    "ADF_DECOY__LIVE_SQL": "true",
}

#: And what a review of 2026-12-30 found open with all of these on (adf/proxy/bystander.py, docs/PENTEST_REPORT.md). Apart from them, since the
#: reported runs were made without it.
HARDENED = ALL_ON | {
    "ADF_CONTAINMENT__FORGIVE_LINKS": "true",
    "ADF_CONTAINMENT__KEEP_APP_COOKIE": "true",
    "ADF_SESSION__ENFORCE_IDLE": "true",
    "ADF_BAIT__ENFORCE_LIMIT": "true",
    "ADF_SESSION__COOKIE_NAME": "visit",        # `adf_sid` says what stands in front of the site
}

#: One status per way a response can reach the score.
_STATUSES = (200, 401, 500)
#: One content type per set of baits that could be injected.
_CONTENT_TYPES = ("text/html", "application/json", "")


def divert_is_certain(*, record, extractor, meter, policy, bite_logodds: float,
                      exposures: dict, categories, applicable_baits, session_id: str) -> bool:
    """Would the policy divert this request no matter what the application answers?

    Pure: the session's extractor is copied, never advanced. Stops at the first answer
    that would not divert, so an ordinary request costs one evaluation."""
    eps = float(policy.fusion.get("epsilon", 1e-6))
    for status in _STATUSES:
        record.response.status = status
        vector = copy.deepcopy(extractor).observe(record)
        scores = meter.score(vector)
        m = min(max(scores.malice, eps), 1.0 - eps)
        z = math.log(m / (1.0 - m)) + bite_logodds
        malice = 1.0 / (1.0 + math.exp(-z)) if z >= 0 else math.exp(z) / (1.0 + math.exp(z))
        for content_type in _CONTENT_TYPES:
            decision = policy.decide(
                session_id=session_id, automation=scores.automation, malice=malice,
                suspected_categories=categories(vector, record.request.path),
                exposures=exposures, applicable_baits=applicable_baits(content_type))
            if decision.action != "divert":
                return False
    return True
