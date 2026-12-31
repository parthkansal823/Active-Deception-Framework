"""
Which page is meant (semester 8)

/rest/memories, /rest/memories/, //rest/memories and /REST/memories are one page for Express, and most of them for many other servers. Whoever compares an address with one that was
written down has to see that, or an attack on the log-in page is none with a slash behind it, and a browser that sends the slash is shown invented comments where everybody sees the real ones.
Both happened with recorded visitors of somebody else's (2027-01-01).

Where an application does tell two of them apart, the second one is taken for the first here, which does no harm: what is public on one page is public, and a log-in page is looked at more closely.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from urllib.parse import quote, unquote

#: Headers in which IIS, Symfony and others take another address for the one that was asked. Only a server in front of them has a reason to send one, and then it names the same page.
_INSTEAD = {"x-original-url", "x-rewrite-url"}
#: And how Rails, Laravel, Spring and Express are told by a form, which knows GET and POST only, that DELETE is meant.
_MEANT = ("x-http-method-override", "x-http-method", "x-method-override")
_FIELD = re.compile(rb"_method[\"']?\s*[=:]?\s*[\"']?([A-Za-z]{3,10})")
_WHOLE = re.compile(r"(?is)https?://([^/]*)/?(.*)")


def without_dots(path: str) -> str:
    """`path`, decoded, as RFC 3986 (5.2.4) and every browser read it: /x/../a and /./a are /a. For some servers `..;` is `..` as well, and is so here."""
    if "/." not in path:
        return path
    out, last = [], ""
    for part in path.split("/")[1:]:
        last = part.partition(";")[0]
        if last == "..":
            del out[-1:]
        elif last != ".":
            out.append(part)
    return "/" + "/".join(out) + ("/" if last in (".", "..") and out else "")


def at_the_door(scope: dict) -> dict:
    """An address with dots in it goes on without them, and `adf_as_sent` keeps it for the log and the detector. Nobody's browser sends one.
    httpx takes them out by itself on the way to the application. So /x/../baskets/7 was a page nobody knew for a lock and for own view, and somebody's basket for the application (2027-01-01).

    And an address begins with a slash. `GET @10.0.0.5/x` behind `http://127.0.0.1:3000` had been a request to 10.0.0.5, made by us from inside. `GET http://anything/x`, as one asks a proxy, is /x here:
    whoever that is, they are asking this site."""
    path = now = scope["path"]
    if not now.startswith("/"):
        now = "/" + (whole[2] if (whole := _WHOLE.match(now)) else now)
    if (now := without_dots(now)) == path:
        return scope
    return {**scope, "path": now, "raw_path": quote(now, safe="/:@!$&'()*+,;=~-._").encode(), "adf_as_sent": path}


def tidy(path: str) -> str:
    """Without dots, and slashes that say nothing. Capitals stay: a part of the address may be a name."""
    path = without_dots(path)
    return path if "//" not in path and (path == "/" or not path.endswith("/")) else "/" + "/".join(p for p in path.split("/") if p)


def page_of(path: str) -> str:
    """The same text for every way to write the address of a page."""
    return tidy(path).lower()


def same_page(path: str, page: str | None) -> bool:
    return bool(page) and page_of(path) == page_of(page)


def like(path: str, pattern: str) -> bool:
    """`pattern` with stars, as /ftp/*"""
    return fnmatchcase(page_of(path), page_of(pattern))


def leads_elsewhere(name: str, value: str, path: str) -> bool:
    """A header that would make the application answer with another page than the one everybody here has looked at."""
    if name.lower() not in _INSTEAD:
        return False
    whole = _WHOLE.match(value.strip())
    return not same_page("/" + unquote(whole[2] if whole else value.strip()).partition("?")[0].lstrip("/"), path)


def methods_of(method: str, headers, query: str, body: bytes) -> set[str]:
    """What the application may take this request for: `POST` with `_method=delete` in the form is a DELETE for some."""
    said = [headers.get(n, "") for n in _MEANT] + [m.decode() for text in (unquote(query).encode("utf-8", "replace"), body) if b"_method" in text for m in _FIELD.findall(text)]
    out = {method, *(m.strip().upper() for m in said if m.strip())}
    return {"GET" if m == "HEAD" else m for m in out}              # its answer says how long the page is
