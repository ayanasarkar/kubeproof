"""Fingerprints: how KubeProof names a secret without keeping it.

Most leaked Kubernetes secrets are long and random (tokens, private keys), so a plain
SHA-256 is safe to show and anyone holding the secret can recompute it. A static token
or a password can be short, though, and a short secret can be guessed back from its
plain hash. Those get a keyed fingerprint (HMAC-SHA256 with a key only this server has).

The owner's agent needs to recognise some stored tokens (legacy service account
tokens, bootstrap tokens) in its own cluster. For those, a random salt and
SHA-256(salt + secret) are kept. The agent hashes what it holds with the same salt
and compares. The salt makes the value useless anywhere else.
"""
import hashlib
import hmac
import secrets

from django.conf import settings

GUESSABLE = {"static_token", "basic_auth"}


def _fingerprint_key():
    return hmac.new(settings.SECRET_KEY.encode(), b"kubeproof-fingerprint-v1", hashlib.sha256).digest()


def of(secret_kind, value):
    """Return (fingerprint, kind): kind is "sha256" or "keyed"."""
    data = value.encode("utf-8", "replace")
    if secret_kind in GUESSABLE:
        return hmac.new(_fingerprint_key(), data, hashlib.sha256).hexdigest(), "keyed"
    return hashlib.sha256(data).hexdigest(), "sha256"


def match_value(parsed):
    """The value an owner's cluster stores for this secret, or None if it stores none we can read."""
    if parsed.secret == "jwt" and parsed.claims.get("legacy_secret"):
        return parsed.secret_value  # a legacy token Secret's data.token
    if parsed.secret == "bootstrap_token":
        return parsed.secret_value.split(".", 1)[1]  # a bootstrap Secret's data.token-secret
    return None


def match_hash(salt_hex, value):
    return hashlib.sha256(bytes.fromhex(salt_hex) + value.encode("utf-8", "replace")).hexdigest()


def new_salt():
    return secrets.token_hex(16)
