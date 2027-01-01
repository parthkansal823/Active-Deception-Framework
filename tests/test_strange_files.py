"""Who looks for what is no part of the site: application.strange_files."""

from __future__ import annotations

from types import SimpleNamespace as N

import pytest

from adf.features.files import Files
from adf.proxy.dialect import ALL_SWITCHES, SWITCHES, Dialect
from tools.real_log_eval import Listening, Visit, record_of


def _asks(*asks) -> list[bool]:
    files = Files()
    return [files.add(N(request=N(path=path), response=N(status=status)), list(typed)) for path, status, *typed in asks]


@pytest.mark.parametrize("path", ["/.env", "/app/.env.bak", "/.git/config", "/.aws/credentials", "/wp-config.php.bak", "/%2e%67it/HEAD", "/web.config", "/id_rsa", "/%2e%2e/%2e%2e/etc/passwd"])
def test_a_secret_that_is_refused_says_enough(path):
    assert _asks((path, 404)) == [True] and _asks((path, 403)) == [True]


def test_a_secret_that_is_there_is_no_secret():
    """A site that keeps source code shows `.env` of somebody's project, and whoever opens it has followed a link."""
    assert _asks(("/asha/shop/src/.env", 200)) == [False]
    assert _asks(("/.env", 200), ("/.env", 200), ("/.git/HEAD", 200)) == [False, False, True], "two different ones are looked for"


@pytest.mark.parametrize("typed", ["../../../etc/passwd", "/etc/passwd", "..%2f..%2fetc%2fpasswd%00", "..%252f..%252fetc%252fshadow", "file:///etc/passwd", "..\\..\\windows\\win.ini", "/proc/self/environ", "....//....//etc/passwd"])
def test_a_file_of_the_server_in_a_field(typed):
    assert _asks(("/page", 200, typed)) == [True]


@pytest.mark.parametrize("typed", ["what is etc passwd", "../index.php", "/etc/passwords-and-you", "C:\\Users\\asha\\photo.jpg", "windows/door", "/studium/index.php?do=1", "procedure/self", "50%"])
def test_what_people_type_is_none(typed):
    assert _asks(("/page", 200, typed), ("/page", 404, typed)) == [False, False]


def test_programs_of_two_kinds_that_are_not_there():
    assert _asks(("/wp-login.php", 404), ("/blog/wp-admin/", 404), ("/phpMyAdmin-5.1/", 404)) == [False, False, True], "one kind alone may be an old link"
    assert _asks(("/wp-login.php", 200), ("/phpmyadmin/", 200)) == [False, False], "this site has them"
    assert _asks(("/wp-login.php", 401), ("/manager/html", 401), ("/solr/", 503), ("/cgi-bin/x", 499)) == [False] * 4, "nobody has been told that it is not there"


@pytest.mark.parametrize("path", ["/.well-known/security.txt", "/asha/shop/.gitignore", "/environment", "/information.php", "/shelling-peas", "/help/config-your-phone", "/manager/people", "/shop/database-design-book",
                                  "/robots.txt", "/favicon.ico", "/ads.txt", "/api/orders/7", "/old-town/map.pdf", "/news/2019/backup-plans"])
def test_dead_links_of_search_engines_are_none(path):
    assert _asks((path, 404), ("/wp-login.php", 404)) == [False, False]


def test_it_moves_who_looks_for_files_and_is_off_by_default():
    assert SWITCHES["keen"] == ALL_SWITCHES and ALL_SWITCHES[-1] == "strange_files" and not Dialect().strange_files
    ears, scanner, person = Listening(), Visit(0, "a browser"), Visit(1, "a browser")
    for path in ("/", "/wp-login.php", "/phpmyadmin/index.php"):
        ears.hear(scanner, record_of(f"GET {path} HTTP/1.1", 200 if path == "/" else 404, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120"))
    for path in ("/", "/old-page", "/wp-login.php", "/old-page/2"):
        ears.hear(person, record_of(f"GET {path} HTTP/1.1", 200 if path == "/" else 404, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120"))
    assert {k: n for k, n in scanner.over.items() if k != "first"} == {"keen": 2} and "keen" not in person.over, "moved at the second kind of program, and by the last switch alone"
