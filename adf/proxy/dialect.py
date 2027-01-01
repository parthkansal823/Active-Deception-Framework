"""
Telling the frozen meter what another application's requests mean (semester 8).

The meter was trained on one portal and knows its login page by name: `/login`, a form
with a `username`. In front of Juice Shop it saw `POST /rest/user/login` with a JSON body
and a 401, took that for a probing error, and diverted every honest visitor who mistyped
a password. The meter was not wrong about the behaviour, it was told the wrong thing.
The same goes for a name with an apostrophe (`names`, adf/proxy/names.py).

A `Dialect` restates such a request in the portal's terms before it is scored. Weights,
features and thresholds stay frozen; the log keeps the request exactly as it was sent.
Configured in the `application:` section, and empty by default, which changes nothing.
"""

from __future__ import annotations

import copy
import json
import re
import urllib.parse
from dataclasses import dataclass

from adf import nested
from adf.addresses import same_page
from adf.decoy.twin import _strings
from adf.features import SessionFeatureExtractor
from adf.features.second import BETWEEN, SecondExtractor
from adf.features.taught import Taught, TaughtExtractor
from adf.proxy import multipart, names
from adf.schema import Record


#: A field that is a password by its name.
_SECRET = re.compile(r"pass|pwd", re.I)


#: The second detector with its switches turned on one after the other, in the order in which real logs led to them. `application.meter` takes each of these names as well as `second`.
SWITCHES: dict[str, tuple[str, ...]] = {"second": ()}
for _name, _switch in (("repaired", "dead_links"), ("wider", "every_field"), ("patient", "answered_numbers"), ("all", "sql_anywhere"), ("careful", "same_address"), ("watchful", "same_tail"), ("calm", "dead_apostrophes"), ("keen", "strange_files")):
    SWITCHES[_name] = (*list(SWITCHES.values())[-1], _switch)
ALL_SWITCHES = SWITCHES["keen"]


@dataclass(frozen=True)
class Dialect:
    login_path: str = ""
    username_field: str = "username"
    #: Pattern for addresses that name one person's object by its number.
    object_path: str = ""
    #: A search for O'Brien, and the error it causes, are no evidence.
    names: bool = False
    #: Tell the meter no more of a good sign than it was fitted on.
    within: bool = False
    second: bool = False                    # the second detector (adf/features/second.py)
    taught: Taught | None = None            # and what the judge taught it about this site (adf/features/taught.py)
    every_field: bool = False               # it looks at the names of fields and at the whole log-in form but the password, and knows more ways of writing SQL
    dead_links: bool = False                # the second detector takes a refusal for one try, whatever numbers the address has (adf/features/second.py)
    answered_numbers: bool = False          # and none for a try if this visitor has been answered with that number before
    sql_anywhere: bool = False              # it knows SQL where a name stands and no value, and looks at every field
    same_address: bool = False              # numbers are gone through only if nothing but the number changes in the path
    same_tail: bool = False                 # the same odd end behind three fields, one after the other, is an attack (adf/features/tails.py)
    dead_apostrophes: bool = False          # a page that is not there is no error that the apostrophe of a word has caused
    strange_files: bool = False             # who asks for a server's secrets, or for programs of two kinds that are not there, is an attacker (adf/features/files.py)

    @property
    def switches(self) -> dict[str, bool]:
        return {k: getattr(self, k) for k in ALL_SWITCHES}

    def extractor(self) -> SessionFeatureExtractor:
        """What measures a new session for the meter."""
        return (TaughtExtractor if self.taught else SecondExtractor)(**self.switches) if self.taught or self.second else _Within() if self.within else SessionFeatureExtractor()

    def is_login(self, path: str) -> bool:
        return same_page(path, self.login_path)

    def surface(self, path: str) -> str:
        """The portal page this address corresponds to. Used only to choose which bait
        fits what the visitor is doing; the score never sees it."""
        if self.is_login(path):
            return "/login"
        if self.object_path and re.match(self.object_path, path):
            return "/records/0"
        return path

    def for_meter(self, record: Record) -> Record:
        out = self._restated(record)
        if self.taught:
            out = copy.copy(out)
            out.evidence = self.taught.of(record)       # of the request as it was sent
        return out

    def _restated(self, record: Record) -> Record:
        if self.names:
            record = _without_apostrophe(record)
        if "multipart/form-data" in record.request.content_type.lower():
            # what was filled in and the names of the files, without the form's own dashes and quotes.
            # What is inside a file is not scored.
            body = record.request.body.encode("utf-8", "replace")
            record = copy.copy(record)
            record.request = copy.copy(record.request)
            record.request.body = (BETWEEN if self.second else " ").join(body[p.start:p.end].decode("utf-8", "replace") if p.filename is None else p.filename
                                           for p in multipart.parts(body, record.request.content_type))
        is_json = "json" in record.request.content_type.lower() or self.second and _is_json(record.request.body)
        if not self.login_path and not (self.second and is_json):       # JSON's own quotes are nothing that was typed, whether or not we know where people log in
            return record
        login = self.is_login(record.request.path)
        if not (login or is_json):
            return record
        out = copy.copy(record)
        out.request = copy.copy(record.request)
        if login:
            named = self._usernames(record.request.body) if (self.second or self.within) and not is_json else []
            name = named[-1] if named else self._username(record.request.body, is_json)
            out.request.path = "/login"
            out.request.body = urllib.parse.urlencode({"username": name})
            # The portal's login cannot be injected, so the meter ignores its body. This
            # one may be: the account name stays in view as a parameter, and only the
            # password, which is supposed to look odd, does not.
            others = self._other_fields(record.request.body, is_json) if self.second and (self.every_field or self.sql_anywhere) else {}
            out.request.query_params = {**record.request.query_params, **others, "username": named or [name]}
        elif record.request.body:
            # the values, as for a query string, without JSON's own quotes and braces
            out.request.body = (BETWEEN if self.second else " ").join(_strings(record.request.body))
        return out

    def _other_fields(self, body: str, is_json: bool) -> dict[str, list[str]]:
        """What the log-in form has besides the name and the password. A password is supposed to look odd."""
        try:
            fields = [(k, x) for k, v in nested.loads(body).items() for x in _strings(json.dumps(v))] if is_json else urllib.parse.parse_qsl(body, keep_blank_values=True)
        except (ValueError, AttributeError):
            return {}
        out: dict[str, list[str]] = {}
        for name, value in fields:
            if name != self.username_field and not _SECRET.search(name):
                out.setdefault(name, []).append(value)
        return out

    def _usernames(self, body: str) -> list[str]:
        """Every one that a form has. `email=' OR 1=1--&email=a` and `email[]=...` are a list for Express and PHP, and a list is pasted into a statement as well as a name."""
        return [v for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True) if k.partition("[")[0].strip() == self.username_field]

    def _username(self, body: str, is_json: bool) -> str:
        try:
            fields = nested.loads(body) if is_json else dict(urllib.parse.parse_qsl(body))
        except ValueError:
            return body
        value = fields.get(self.username_field, "") if isinstance(fields, dict) else body
        return value if isinstance(value, str) else json.dumps(value)


#: What an attacker can send as much of as they like and the frozen meter takes for a good sign (its weight is negative), with the largest
#: value in the data it was fitted on, data/corpus/round1. tests/test_padded.py checks that none is missing.
FITTED = {"mal_input_length": 83.0, "mal_failed_auth": 14.0}


class _Within(SessionFeatureExtractor):
    """A linear meter does not know where its data ended. A thousand letters in a comment, or 150 failed logins, outweighed the UNION SELECT that came with them."""

    def observe(self, record: Record) -> dict[str, float]:
        out = super().observe(record)
        return out | {name: min(out[name], most) for name, most in FITTED.items()}


def _is_json(body: str) -> bool:
    """Whatever it is called. Some applications read it all the same."""
    if body.lstrip()[:1] not in ("{", "["):
        return False
    try:
        nested.loads(body)
        return True
    except (ValueError, RecursionError):
        return False


def _in_json(value) -> list[str]:
    """Every text in it, the names of the fields too."""
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in (k, *_in_json(v))]
    if isinstance(value, list):
        return [t for v in value for t in _in_json(v)]
    return [value] if isinstance(value, str) else []


def _put(value, instead: dict[str, str]):
    if isinstance(value, dict):
        return {k: _put(v, instead) for k, v in value.items()}
    if isinstance(value, list):
        return [_put(v, instead) for v in value]
    return instead.get(value, value) if isinstance(value, str) else value


def _without_apostrophe(record: Record) -> Record:
    """The request as if the name in it had none, and had caused no error. Anything it cannot read in full stays as it is."""
    sent = record.request
    fields, kind = None, sent.content_type.lower()
    if sent.body:
        try:
            if "json" in kind:
                fields = nested.loads(sent.body)
            elif "x-www-form-urlencoded" in kind:
                fields = {k: v for k, v in urllib.parse.parse_qs(sent.body, keep_blank_values=True, strict_parsing=True).items()}
        except ValueError:
            pass
        if fields is None or sent.body_truncated:
            return record
    instead = names.plain([urllib.parse.unquote(sent.path), *sent.query_params, *(v for vs in sent.query_params.values() for v in vs), *_in_json(fields)])
    if not instead:
        return record
    out = copy.copy(record)
    out.request, out.response = copy.copy(sent), copy.copy(record.response)
    out.request.query_params = _put(sent.query_params, instead)
    if fields is not None:
        out.request.body = json.dumps(_put(fields, instead), ensure_ascii=False) if "json" in kind else urllib.parse.urlencode(_put(fields, instead), doseq=True)
    if out.response.status >= 500:
        out.response.status = 200
    return out
