"""
Passwords stored with a salt, as most applications store them (semester 8).

A plain digest can be computed from a password and looked up. A salted one cannot: whose it is has to be
known first, and then the slow function is run with that person's salt. `adf/decoy/twin.py` needs two things
of it: does this password open that account, and what would another password look like stored the same way.

Known forms: Werkzeug (Flask), Django, bcrypt with the package `bcrypt`, and Argon2 with `argon2-cffi`. Anything else that looks
like a salted digest is recognised as such, and own view refuses to start with it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re

from adf import nested

_PBKDF2_HEX = re.compile(r"(pbkdf2:(sha\d+):(\d+)\$)([^$]+)\$[0-9a-f]+")
_PBKDF2_B64 = re.compile(r"(pbkdf2_(sha\d+)\$(\d+)\$)([^$]+)\$[A-Za-z0-9+/=]+")
_SCRYPT = re.compile(r"(scrypt:(\d+):(\d+):(\d+)\$)([^$]+)\$[0-9a-f]+")
_BCRYPT = re.compile(r"(\$2[abxy]\$\d\d\$)([./A-Za-z0-9]{22})[./A-Za-z0-9]{31}")
_ARGON2 = re.compile(r"(\$argon2(id|i|d)\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$)([A-Za-z0-9+/]{11,})\$([A-Za-z0-9+/]+)")
_SALTED = re.compile(r"\$\w+\$.{8,}|\{[\w-]+\}.{16,}|\w+(:\w+)*\$[^$]+\$.{8,}", re.S)


def is_salted(stored: str) -> bool:
    return _SALTED.fullmatch(stored) is not None


def _stored(password: str, like: str, salt: str | None = None) -> str | None:
    """`password` as `like` is stored, with the same salt unless another is given. None: a form we do not know."""
    word = nested.whole(password).encode()
    if m := _PBKDF2_HEX.fullmatch(like):
        salt = salt or m[4]
        return f"{m[1]}{salt}${hashlib.pbkdf2_hmac(m[2], word, salt.encode(), int(m[3])).hex()}"
    if m := _PBKDF2_B64.fullmatch(like):
        salt = salt or m[4]
        return f"{m[1]}{salt}${base64.b64encode(hashlib.pbkdf2_hmac(m[2], word, salt.encode(), int(m[3]))).decode()}"
    if m := _SCRYPT.fullmatch(like):
        n, r, p, salt = int(m[2]), int(m[3]), int(m[4]), salt or m[5]
        return f"{m[1]}{salt}${hashlib.scrypt(word, salt=salt.encode(), n=n, r=r, p=p, maxmem=132 * n * r * p).hex()}"
    if m := _BCRYPT.fullmatch(like):
        try:
            import bcrypt
        except ImportError:
            return None
        salt = (salt or m[2])[:21] + m[2][21]           # only four letters may stand last
        return bcrypt.hashpw(word[:72], (m[1] + salt).encode()).decode()
    if m := _ARGON2.fullmatch(like):
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError:
            return None
        bare = lambda b: base64.b64encode(b).decode().rstrip("=")
        whole = lambda text: base64.b64decode(text + "=" * (-len(text) % 4))
        salt = (salt or m[7])[:-1] + m[7][-1]           # as many bits as there were, and no more
        return f"{m[1]}{salt}$" + bare(hash_secret_raw(word, whole(salt), time_cost=int(m[5]), memory_cost=int(m[4]), parallelism=int(m[6]), hash_len=len(whole(m[8])),
                                                       type={"id": Type.ID, "i": Type.I, "d": Type.D}[m[2]], version=int(m[3])))
    return None


def is_known(stored: str) -> bool:
    return any(x.fullmatch(stored) for x in (_PBKDF2_HEX, _PBKDF2_B64, _SCRYPT)) or (
        any(x.fullmatch(stored) for x in (_BCRYPT, _ARGON2)) and _stored("", stored) is not None)


def needs_a_package(stored: str) -> str:
    """The name of the package without which this one cannot be checked, or nothing."""
    return next((name for x, name in ((_BCRYPT, "bcrypt"), (_ARGON2, "argon2-cffi")) if x.fullmatch(stored) and not is_known(stored)), "")


def salt_of(stored: str) -> str:
    return next((m[m.lastindex - (x is _ARGON2)] for x in (_PBKDF2_HEX, _PBKDF2_B64, _SCRYPT, _BCRYPT, _ARGON2) if (m := x.fullmatch(stored))), "")


def opens(stored: str, password: str) -> bool:
    again = _stored(password, stored)
    return again is not None and hmac.compare_digest(again.encode(), stored.encode())


def stored_like(stored: str, password: str, salt: str) -> str | None:
    return _stored(password, stored, salt)
