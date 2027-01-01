"""
What the second detector measures (semester 8, `application.meter: second`).

The features carry the names of the first detector's, so that everything around the meter stays as it is, but six of them mean something else:

  mal_db_keyword_hits     1 if a value in this request leaves its quotes and is SQL (adf/meter/sql_shape.py). The first counts words such as "select"
  mal_db_keyword_any      1 from the first such request on
  mal_input_length        always 0: how long a text is says nothing, and filler counted for the attacker
  mal_special_char_ratio  always 0: filler dilutes it
  mal_error_ratio         only errors that what was typed may have caused: a value left its quotes, or a one-time code was refused. On the portal honest visitors hardly
                          ever meet an error, so any error at all looked like an attacker, and in front of VAmPI one page that did not exist was enough to be moved
  mal_param_mutation      how many different numbers were asked for and refused, less one. A dead link happens to anybody. Going through other people's records by number
                          meets one gap after the other

With `dead_links` a refusal counts once. On a real shop (tools/real_log_eval.py) one product that was no longer there, /product/25837/53118/, was two numbers and so already somebody going through
numbers, and so were a picture that is gone and a product that is gone. So one request is one try, only tries at the same kind of address count together, and a gateway that got no answer has refused nobody.

With `every_field` it looks where attackers on a real server had put their injections and it had not: into the names of fields, and into the fields of the log-in form that are neither the name
nor the password (the dialect hands them over). And it knows four more ways of writing one (`wide` in adf/meter/sql_shape.py).

With `answered_numbers` a number that this visitor has been answered with before is no try at one. An honest visitor of Juice Shop, recorded by others (tools/recorded_eval.py), wanted more of two things
in the basket and was told "only up to 5" and "out of stock": two numbers refused. But the shop itself had shown both, a moment before.

With `same_tail` the same odd end behind the values of three fields, one after the other, counts as an injection (adf/features/tails.py).

With `dead_apostrophes` a page that is not there (404, 410) is no error that the apostrophe of a word has caused. /what-did-jessie's-dad-do is a dead link, and a robot that followed it was moved at its
first request. Any other quote counts as before, at the first one: on a public site 73 of 242 attackers sent a single request, with a quote in it, for a page that was not there.

With `strange_files` whoever asks for the secrets of a server (/.env, /etc/passwd), or for programs of two kinds that are not there, counts as somebody who injects (adf/features/files.py).

The path is looked at as well, since some applications take names from it. A password is not: it is supposed to look odd, and the log does not have it.
"""

from __future__ import annotations

import itertools
import re
import urllib.parse
from collections import defaultdict

from adf.decoy.xml_body import fields, is_xml
from adf.features.extractor import _AUTH_PATHS, SessionFeatureExtractor
from adf.features.files import Files
from adf.features.tails import BETWEEN, Ends
from adf.meter.sql_shape import breaks, injects
from adf.schema import Record

#: Where a refusal is a wrong guess at somebody's code.
_CODES = _AUTH_PATHS - {"/login"}
#: The application was not there to refuse anything. 500 is not among them: many answer so for a number they do not have.
_DOWN = {502, 503, 504}
#: So many values of one request are looked at, each once. No form has more than a thousand, and a list of twenty thousand names takes half a second.
_MOST = 20_000
#: There is no such page. Whatever stumbles over a quote says something else, 500 as a rule.
_NOT_THERE = {404, 410}
#: garvin's-funeral, Don't-Do: an apostrophe between two letters.
_IN_A_WORD = re.compile(r"(?<=[^\W\d_])['\u2019](?=[^\W\d_])")


def typed_values(record: Record, names: bool = False) -> list[str]:
    ask = record.request
    out = [v for values in ask.query_params.values() for v in values] + (list(ask.query_params) if names else [])
    if ask.body and ask.path not in _AUTH_PATHS:
        kind = ask.content_type.lower()
        if BETWEEN in ask.body or "form-urlencoded" not in kind:
            out += ask.body.split(BETWEEN)
            if BETWEEN not in ask.body and "json" not in kind and "multipart/" not in kind:
                if is_xml(ask.body):
                    out += [v for _, v in fields(ask.body)]
                elif "=" in ask.body:                       # a form that does not say so
                    out += [v for _, v in urllib.parse.parse_qsl(ask.body)]
        else:
            out += [x for field in urllib.parse.parse_qsl(ask.body, keep_blank_values=True) for x in (field if names else field[1:])]
    return out + [part for part in urllib.parse.unquote(ask.path).split("/") if part]


class SecondExtractor(SessionFeatureExtractor):
    def __init__(self, dead_links: bool = False, every_field: bool = False, answered_numbers: bool = False, sql_anywhere: bool = False, same_address: bool = False,
                 same_tail: bool = False, dead_apostrophes: bool = False, strange_files: bool = False) -> None:
        super().__init__()
        self._every_field = every_field or sql_anywhere     # an injection where a name stands is often in the name of a field
        self._anywhere = sql_anywhere
        self._injected = False
        self._ends = Ends() if same_tail else None
        self._files = Files() if strange_files else None
        self._probed = 0
        self._dead_apostrophes = dead_apostrophes
        self._refused: set[str] = set()
        self._dead_links = dead_links or same_address
        self._same_address = same_address
        self._answered: set[tuple[str, tuple[str, ...]]] | None = set() if answered_numbers else None
        self._tries: dict[str, set[tuple[str, ...]]] = defaultdict(set)     # kind of address -> the numbers it was refused with

    def _numbers_tried(self) -> int:
        """How many different ones were refused, less one: a dead link happens to anybody."""
        return max(max(map(len, self._tries.values()), default=0) if self._dead_links else len(self._refused), 1) - 1

    def _a_dead_link(self, status: int, typed: list[str]) -> bool:
        """Is every quote in it the apostrophe of a word, in the address of a page that is gone?"""
        return self._dead_apostrophes and status in _NOT_THERE and not any(breaks(_IN_A_WORD.sub("", urllib.parse.unquote(v))) for v in typed)

    def observe(self, record: Record) -> dict[str, float]:
        out = super().observe(record)
        typed = typed_values(record)
        now = any(injects(v, self._every_field, self._anywhere) for v in itertools.islice(dict.fromkeys(typed_values(record, names=True) if self._every_field else typed), _MOST))
        now = now or self._ends is not None and self._ends.add(record)
        now = now or self._files is not None and self._files.add(record, typed)
        self._injected = self._injected or now
        refused = record.response.status >= 400 and not (record.response.status == 401 and record.request.path == "/login")
        self._probed += refused and (record.request.path in _CODES or any(map(breaks, typed)) and not self._a_dead_link(record.response.status, typed))
        if refused or self._answered is not None:
            parts = record.request.path.split("/")
            numbers = tuple(v for v in (*parts, *(v for given in record.request.query_params.values() for v in given)) if v.isdecimal())
            kind = "/".join("0" if part.isdecimal() else part for part in parts) if self._same_address else "/".join(itertools.takewhile(lambda part: not part.isdecimal(), parts))
            if not refused:
                if numbers and 200 <= record.response.status < 400:
                    self._answered.add((kind, numbers))
            elif self._answered is None or (kind, numbers) not in self._answered:
                self._refused.update(numbers)
                if numbers and record.response.status not in _DOWN:
                    self._tries[kind].add(numbers)
        return out | {"mal_param_mutation": float(self._numbers_tried()), "mal_error_ratio": self._probed / self._responses if self._responses else 0.0, "mal_input_length": 0.0, "mal_special_char_ratio": 0.0, "mal_db_keyword_hits": float(now), "mal_db_keyword_any": float(self._injected)}
