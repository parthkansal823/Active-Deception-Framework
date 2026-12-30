"""
Can a token be forged on this site? (semester 8, for adf/protect/retest.py)

A log holds no tokens, only what they said. So a request that came with a token of somebody who had not signed in cannot be made again as it was, and the judge gives it a genuine one, to see
what it obtained. For a test of a repair that would be wrong: with a genuine token it works on every version. Here the token is forged as attackers do: the genuine one is opened, and signed
anew without the site's key. If one of these is accepted, whoever knows how can be anybody. If none is, nothing can be said about how the attacker had got theirs.

The ways are those of OWASP's list for JSON Web Tokens: no algorithm, no signature, and a key that everybody guesses first.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

#: What people write there and forget to change.
KEYS = """secret secretkey secret_key secret-key secret123 mysecret mysecretkey my_secret_key my-secret-key supersecret supersecretkey super_secret_key super-secret-key your_secret_key your-secret-key your-256-bit-secret
your_jwt_secret your-jwt-secret jwt jwtsecret jwt_secret jwt-secret jwt_secret_key jwtkey key key123 private privatekey private_key public token tokensecret auth authsecret session signature password password123 passw0rd pass
123456 12345678 123456789 1234567890 qwerty abc123 letmein welcome admin root master test testing test123 dev development prod production staging example sample demo default changeme change_me change-me changeit
random string hello world foo bar app api server backend user login s3cr3t shhhhh shhhh topsecret none null undefined""".split() + ["", "keyboard cat", "secret key", "a secret", "my secret"]
WAYS = ["without a signature", *(f"algorithm {a}" for a in ("none", "None", "NONE", "nOnE")), *(f"key {k}" for k in KEYS)]

_b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def forged(token: str, how: str) -> str:
    """The same claims, signed by somebody who does not have the key."""
    parts = token.split(".")
    if len(parts) != 3:
        return token
    if how == "without a signature":
        return f"{parts[0]}.{parts[1]}."
    kind, _, word = how.partition(" ")
    if kind == "algorithm":
        return f"{_b64(json.dumps({'alg': word, 'typ': 'JWT'}).encode())}.{parts[1]}."
    said = f"{_b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())}.{parts[1]}"
    return f"{said}.{_b64(hmac.new(word.encode(), said.encode(), hashlib.sha256).digest())}"
