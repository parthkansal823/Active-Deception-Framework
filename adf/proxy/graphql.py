"""
Does a POST only read? (semester 8, `decoy.reading_posts`)

Since GraphQL, and in many APIs that search, a page is READ with a POST. Own view tells reading from changing by the method, so such a question went to the
real application as if it changed something: the visitor saw invented data either way, but whether both copies agreed was a bit about the real one.

Whatever is not certainly a question counts as a change: a change taken for a question would never reach the real application.
"""

from __future__ import annotations

import re

from adf import nested

_NOT_CODE = re.compile(r'"""(?:\\"""|.)*?"""|"(?:\\.|[^"\\\n])*"|#[^\n]*', re.S)


def only_reads(text: str) -> bool:
    """`text`: the body of a request to an address declared to answer questions. A GraphQL document in it decides, if there is one."""
    try:
        sent = nested.loads(text)
    except ValueError:
        return False
    asked = sent if isinstance(sent, list) else [sent]
    if not asked or not all(isinstance(x, dict) for x in asked):
        return False
    if not any("query" in x or "extensions" in x or "operationName" in x for x in asked):
        return True                                     # not GraphQL: the address was declared, and that is all there is to go by
    for x in asked:
        document = x.get("query")
        if not isinstance(document, str):
            return False                                # only the digest of a question the server knows
        code = _NOT_CODE.sub(" ", document)
        if '"' in code or re.search(r"\b(mutation|subscription)\b", code) or not re.match(r"[\s,\ufeff]*(\{|query\b|fragment\b)", code):
            return False
    return True
