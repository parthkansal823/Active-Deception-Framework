"""
Who looks for what is no part of this site (semester 8, `application.strange_files`).

A scanner goes through a list: the files in which servers and their developers keep secrets (`/.env`, `/.git/config`), and the programs in which holes are known (`/wp-login.php`, `/phpmyadmin/`,
`/actuator`). Nearly all of it is not there, so the visitor gets nothing, and the second detector sees a few dead links. At a university 2 of 125 visitors who asked for
`/etc/passwd` were moved, and the next thing on the list may be something the site does have.

Dead links are what search engines and people follow too. What tells a scanner apart is the names:

  * A SECRET FILE that was refused. No page links to `/.env`, and nobody mistypes it. Answered, it counts only together with a second one: a site that keeps source code may show such files.
  * A FILE OF THE SERVER in a field or behind `../`: `/etc/passwd`, `/proc/self/environ`. Whatever the answer was.
  * Programs of TWO KINDS, both refused. One alone may be an old link: many a site was made with WordPress once. Nobody looks for WordPress and for the page of a router.

The names are those that security tools generally ask for. They were written down before the visits of the logs in docs/SEM8_PLAN.md had been looked at for it, and what was added later is marked.
"""

from __future__ import annotations

import itertools
import re
import urllib.parse

from adf.schema import Record

#: One part of an address. `/.well-known/` is no secret, and nor is `.gitignore` of a project that is shown.
SECRET = re.compile(r"\.env([._-][\w.-]+)?|\.(git|svn|hg|bzr|aws|ssh|docker|kube|azure|gnupg)|\.(git-credentials|gitconfig|npmrc|pypirc|netrc|pgpass|my\.cnf|htpasswd|htaccess|bash_history|mysql_history|ds_store)"
                    r"|id_(rsa|dsa|ecdsa|ed25519)(\.\w+)?|wp-config[\w.-]*\.(php|txt|bak|old|inc|save|orig)[\w.~]*|web\.config[\w.~]*|sftp-config\.json|docker-compose[\w.-]*\.ya?ml", re.I)
SERVERS = re.compile(r"(^|[/\\])(etc[/\\]+(passwd|shadow|group|hosts|issue)|proc[/\\]+(self|version|\d+)([/\\]|$)|(windows|winnt)[/\\]+(win\.ini|system32)|boot\.ini|web-inf[/\\]+web\.xml)", re.I)
PROGRAMS = {name: re.compile(rf"(?:^|/)(?:{names})", re.I) for name, names in {
    "wordpress": r"wp-login\.php|xmlrpc\.php|wp-admin(/|$)|wlwmanifest\.xml",
    "a database's page": r"php-?my-?admin[^/]*(/|$)|pma[\w.-]*(/|$)|(my|mysql|db|web|sql)-?admin(/|$)|mysqlmanager(/|$)|adminer[\w.-]*\.php",
    "java servers": r"manager/(html|text|status)|host-manager(/|$)|(jmx|web|admin)-console(/|$)|invoker/|axis2(-admin)?/|jbossws",
    "java programs": r"actuator(/|$)|solr(/|$)|struts|druid/|nacos/|jenkins(/|$)|geoserver/",
    "routers and cameras": r"hnap1|boaform/|gponform/|goform/|setup\.cgi|tmunblock\.cgi|hedwig\.cgi|currentsetting\.htm|onvif/|sdk/weblanguage",
    "cgi": r"cgi-bin/.",
    "php parts": r"(vendor/)?phpunit/|.*eval-stdin\.php|_ignition/|telescope/requests|(index\.php/)?.*invokefunction|thinkphp",
    "mail and vpn": r"owa/|ecp/|autodiscover/|ews/|dana-na/|remote/(login|fgt_lang)|global-protect/|\+cscoe\+/",
    "a shell": r"(c99|r57|wso\d*|b374k|alfa\w*|shell\d*|webshell|cmd|eval)\.(php\d?|aspx?|jspx?)$",
    "what php says": r"(php_?info|info)\.php$|server-(status|info)$",
    "other sites' systems": r"administrator/index\.php|typo3/|bitrix/admin|magento_version|sites/default/|user/register\.php|joomla",
    "copies": r"[\w.-]*(backup|dump|database|www|site|public_html|htdocs|wwwroot|old)[\w.-]*\.(zip|rar|7z|tar|tgz|gz|sql|bak)(\.\w+)?$",
    "settings": r"(config|configuration|settings|database|parameters|secrets|credentials)\.(php|inc|ya?ml|json|xml|ini|py|rb)(\.\w+|~)?$",
    "language models": r"v1/models$|api/(tags|generate)$",
}.items()}
#: Refused by this site. 401 asks for a name first, 429 says later, and 499 is written by nginx for who had left.
_REFUSED = range(400, 500)
_NO_WORD = (401, 429, 499)


def _plain(text: str) -> str:
    """Scanners write `%252e%252e%252f`, and servers open it twice."""
    for _ in range(3):
        if "%" not in text or (opened := urllib.parse.unquote(text)) == text:
            break
        text = opened
    return text.replace("\x00", "")


class Files:
    """What one visitor has looked for so far. Small, because the proxy copies it for every answer it thinks through."""

    def __init__(self) -> None:
        self._secret: frozenset[str] = frozenset()
        self._programs: frozenset[str] = frozenset()

    def add(self, record: Record, typed: list[str]) -> bool:
        """Is this request one that says: they look for what is no part of this site?"""
        status, path = record.response.status, _plain(record.request.path)
        refused = status in _REFUSED and status not in _NO_WORD
        if SERVERS.search(path) and (refused or ".." in path) or any(SERVERS.search(_plain(v)) for v in itertools.islice(typed, 400) if len(v) < 4000 and ("/" in v or "\\" in v or "%" in v)):
            return True
        if found := next((part.lower() for part in path.split("/") if part and SECRET.fullmatch(part)), None):
            self._secret |= {found}
            return refused or len(self._secret) > 1
        if refused and len(path) < 2000 and (kinds := {name for name, wanted in PROGRAMS.items() if wanted.search(path)}):
            new = not kinds <= self._programs
            self._programs |= kinds
            return len(self._programs) > 1 and new
        return False
