"""Check a token signature against the issuer's PUBLIC keys.

The token is never sent anywhere. The issuer URL comes from untrusted input,
so only known cloud issuer hosts are contacted (this prevents SSRF).
"""
import json
from urllib.parse import urlsplit

import jwt
import requests
from django.conf import settings

from .parser import cluster_from_issuer

MAX_RESPONSE = 256 * 1024
ALGORITHMS = {"RS256", "ES256"}


def _fetch_json(url):
    with requests.get(url, timeout=5, allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise ValueError("unexpected status")
        body = response.raw.read(MAX_RESPONSE + 1, decode_content=True)
    if len(body) > MAX_RESPONSE:
        raise ValueError("response too large")
    return json.loads(body)


def fetch_jwks(issuer):
    if settings.LOCAL_JWKS_FILE and issuer == settings.LOCAL_JWKS_ISSUER:
        with open(settings.LOCAL_JWKS_FILE) as handle:
            return json.load(handle)
    if not cluster_from_issuer(issuer):  # exact GKE / EKS / AKS URL shapes only
        return None
    discovery = _fetch_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    jwks_uri = discovery["jwks_uri"]
    parts = urlsplit(jwks_uri)
    if parts.scheme != "https" or parts.netloc != urlsplit(issuer).netloc:
        return None
    return _fetch_json(jwks_uri)


def verify_signature(token, issuer):
    """Return 'verified', 'failed' or 'not_checked'."""
    try:
        jwks = fetch_jwks(issuer)
        keys = jwks["keys"] if jwks else None
        header = jwt.get_unverified_header(token)
    except Exception:
        return "not_checked"
    if not keys:
        return "not_checked"
    if header.get("alg") not in ALGORITHMS:
        return "failed"
    if header.get("kid"):
        keys = [k for k in keys if k.get("kid") == header["kid"]]
        if not keys:
            return "not_checked"  # the issuer may have rotated that key: not proof of a forgery
    for jwk in keys:
        try:
            jwt.decode(token, jwt.PyJWK(jwk, algorithm=header["alg"]).key,
                       algorithms=[header["alg"]],
                       options={"verify_exp": False, "verify_aud": False,
                                "verify_nbf": False, "verify_iat": False})
            return "verified"
        except Exception:
            continue
    return "failed"
