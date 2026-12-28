"""
Telling the frozen meter what another application's requests mean (semester 8).

The meter was trained on one portal and knows its login page by name: `/login`, a form
with a `username`. In front of Juice Shop it saw `POST /rest/user/login` with a JSON body
and a 401, took that for a probing error, and diverted every honest visitor who mistyped
a password. The meter was not wrong about the behaviour, it was told the wrong thing.

A `Dialect` restates such a request in the portal's terms before it is scored. Weights,
features and thresholds stay frozen; the log keeps the request exactly as it was sent.
Configured in the `application:` section, and empty by default, which changes nothing.
"""

from __future__ import annotations

import copy
import urllib.parse
from dataclasses import dataclass

from adf.decoy.twin import _strings
from adf.schema import Record


@dataclass(frozen=True)
class Dialect:
    login_path: str = ""
    username_field: str = "username"

    def for_meter(self, record: Record) -> Record:
        if not self.login_path:
            return record
        is_json = "json" in record.request.content_type
        login = record.request.path == self.login_path
        if not (login or is_json):
            return record
        out = copy.copy(record)
        out.request = copy.copy(record.request)
        if login:
            name = self._username(record.request.body, is_json)
            out.request.path = "/login"
            out.request.body = urllib.parse.urlencode({"username": name})
            # The portal's login cannot be injected, so the meter ignores its body. This
            # one may be: the account name stays in view as a parameter, and only the
            # password, which is supposed to look odd, does not.
            out.request.query_params = {**record.request.query_params, "username": [name]}
        elif record.request.body:
            # the values, as for a query string, without JSON's own quotes and braces
            out.request.body = " ".join(_strings(record.request.body))
        return out

    def _username(self, body: str, is_json: bool) -> str:
        import json
        try:
            fields = json.loads(body) if is_json else dict(urllib.parse.parse_qsl(body))
        except ValueError:
            return body
        value = fields.get(self.username_field, "") if isinstance(fields, dict) else body
        return value if isinstance(value, str) else json.dumps(value)
