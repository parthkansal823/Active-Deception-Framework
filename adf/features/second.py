"""
What the second detector measures (semester 8, `application.meter: second`).

The features carry the names of the first detector's, so that everything around the meter stays as it is, but four of them mean something else:

  mal_db_keyword_hits     1 if a value in this request leaves its quotes and is SQL (adf/meter/sql_shape.py). The first counts words such as "select"
  mal_db_keyword_any      1 from the first such request on
  mal_input_length        always 0: how long a text is says nothing, and filler counted for the attacker
  mal_special_char_ratio  always 0: filler dilutes it

The path is looked at as well, since some applications take names from it. A password is not: it is supposed to look odd, and the log does not have it.
"""

from __future__ import annotations

import urllib.parse

from adf.features.extractor import _AUTH_PATHS, SessionFeatureExtractor
from adf.meter.sql_shape import injects
from adf.schema import Record

#: Between the values of a JSON body, which the dialect hands over as one text.
BETWEEN = "\x1f"


def typed_values(record: Record) -> list[str]:
    ask = record.request
    out = [v for values in ask.query_params.values() for v in values]
    if ask.body and ask.path not in _AUTH_PATHS:
        if BETWEEN in ask.body or "form-urlencoded" not in ask.content_type.lower():
            out += ask.body.split(BETWEEN)
        else:
            out += [v for _, v in urllib.parse.parse_qsl(ask.body, keep_blank_values=True)]
    return out + [part for part in urllib.parse.unquote(ask.path).split("/") if part]


class SecondExtractor(SessionFeatureExtractor):
    def __init__(self) -> None:
        super().__init__()
        self._injected = False

    def observe(self, record: Record) -> dict[str, float]:
        out = super().observe(record)
        now = any(map(injects, typed_values(record)))
        self._injected = self._injected or now
        return out | {"mal_input_length": 0.0, "mal_special_char_ratio": 0.0, "mal_db_keyword_hits": float(now), "mal_db_keyword_any": float(self._injected)}
