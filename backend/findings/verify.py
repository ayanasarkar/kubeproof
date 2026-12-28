"""Check a token signature against the issuer's PUBLIC keys.

The token is never sent anywhere. The issuer URL comes from untrusted input,
so only known cloud issuer hosts are contacted (this prevents SSRF).
"""
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import jwt
import requests
from django.conf import settings
from django.core.cache import cache

from .parser import cluster_from_issuer

MAX_RESPONSE = 256 * 1024
ALGORITHMS = {"RS256", "ES256"}
CACHE_SECONDS = 600


class HttpStatus(ValueError):
    """A provider page answered with something other than 200."""

    def __init__(self, code):
        super().__init__(f"unexpected status {code}")
        self.code = code


GONE = (404, 410)  # what a provider's issuer page answers once the cluster is deleted


@dataclass
class SignatureCheck:
    result: str  # verified, failed or not_checked
    # why it was not checked: legacy_issuer, unknown_issuer, keys_unavailable, unknown_key,
    # bad_algorithm, no_token
    reason: str = ""
    jwks_uri: str = ""
    kid: str = ""
    alg: str = ""

    def receipt(self, issuer):
        """What a recipient needs to check the result without trusting us."""
        if self.result not in ("verified", "failed"):
            return None
        return {"issuer": issuer, "jwks_uri": self.jwks_uri, "kid": self.kid, "alg": self.alg,
                "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def _fetch_json(url):
    with requests.get(url, timeout=5, allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise HttpStatus(response.status_code)
        body = response.raw.read(MAX_RESPONSE + 1, decode_content=True)
    if len(body) > MAX_RESPONSE:
        raise ValueError("response too large")
    return json.loads(body)


def fetch_jwks(issuer, fresh=False):
    """Return (jwks, jwks_uri), or (None, "") for an issuer we may not contact."""
    if settings.LOCAL_JWKS_FILE and issuer == settings.LOCAL_JWKS_ISSUER:
        try:
            with open(settings.LOCAL_JWKS_FILE) as handle:
                return json.load(handle), "file:" + settings.LOCAL_JWKS_FILE.rsplit("/", 1)[-1]
        except FileNotFoundError:
            raise HttpStatus(404) from None  # a local cluster's key file removed: treated as the issuer gone
    if not cluster_from_issuer(issuer):  # exact GKE / EKS / AKS URL shapes only
        return None, ""
    key = "jwks:" + hashlib.sha256(issuer.encode()).hexdigest()
    if not fresh and (hit := cache.get(key)):
        return hit
    discovery = _fetch_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    jwks_uri = discovery["jwks_uri"]
    parts = urlsplit(jwks_uri)
    if parts.scheme != "https" or parts.netloc != urlsplit(issuer).netloc:
        raise ValueError("the key set is on another host")
    result = (_fetch_json(jwks_uri), jwks_uri)
    cache.set(key, result, CACHE_SECONDS)
    return result


def _keys_for(header, issuer):
    """The issuer's keys that could have signed this token, refreshing once on a key miss."""
    for fresh in (False, True):
        jwks, uri = fetch_jwks(issuer, fresh=fresh)
        keys = jwks.get("keys") if isinstance(jwks, dict) else None
        if not isinstance(keys, list) or not keys:
            return None, uri
        if header.get("kid"):
            keys = [k for k in keys if isinstance(k, dict) and k.get("kid") == header["kid"]]
        if keys or uri.startswith("file:"):
            return keys, uri
    return [], uri


def decode_verified(token, issuer, **options):
    """Decode a token only if the issuer's public keys signed it. Raises on failure."""
    header = jwt.get_unverified_header(token)
    if header.get("alg") not in ALGORITHMS:
        raise jwt.InvalidAlgorithmError("algorithm not allowed")
    keys, _ = _keys_for(header, issuer)
    for jwk in keys or []:
        try:
            return jwt.decode(token, jwt.PyJWK(jwk, algorithm=header["alg"]).key,
                              algorithms=[header["alg"]], **options)
        except jwt.InvalidSignatureError:
            continue
    raise jwt.InvalidSignatureError("no key matched")


def check_signature(token, issuer):
    if not token:
        return SignatureCheck("not_checked", "no_token")
    if issuer == "kubernetes/serviceaccount":
        return SignatureCheck("not_checked", "legacy_issuer")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        return SignatureCheck("not_checked", "no_token")
    kid, alg = str(header.get("kid") or "")[:100], str(header.get("alg") or "")[:10]
    if alg not in ALGORITHMS:
        return SignatureCheck("failed", "bad_algorithm", kid=kid, alg=alg)
    try:
        keys, uri = _keys_for(header, issuer)
    except Exception:
        return SignatureCheck("not_checked", "keys_unavailable", kid=kid, alg=alg)
    if keys is None:
        reason = "unknown_issuer" if not uri else "keys_unavailable"
        return SignatureCheck("not_checked", reason, jwks_uri=uri, kid=kid, alg=alg)
    if not keys:  # the issuer may have rotated that key: not proof of a forgery
        return SignatureCheck("not_checked", "unknown_key", jwks_uri=uri, kid=kid, alg=alg)
    for jwk in keys:
        try:
            jwt.decode(token, jwt.PyJWK(jwk, algorithm=alg).key, algorithms=[alg],
                       options={"verify_exp": False, "verify_aud": False,
                                "verify_nbf": False, "verify_iat": False})
            return SignatureCheck("verified", jwks_uri=uri, kid=kid, alg=alg)
        except Exception:
            continue
    return SignatureCheck("failed", jwks_uri=uri, kid=kid, alg=alg)


def current_kids(issuer):
    """The key IDs the issuer publishes right now, fetched fresh.

    Returns a set, or None for an issuer we may not contact. Raises HttpStatus(404 or 410)
    when the issuer page is gone, and other exceptions when the provider did not answer.
    """
    jwks, _ = fetch_jwks(issuer, fresh=True)
    if jwks is None:
        return None
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise ValueError("no key list")
    return {str(k.get("kid")) for k in keys if isinstance(k, dict) and k.get("kid")}


def verify_signature(token, issuer):
    """Return 'verified', 'failed' or 'not_checked'."""
    return check_signature(token, issuer).result
