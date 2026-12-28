"""Signatures: DSSE envelopes with Ed25519 keys.

DSSE (Dead Simple Signing Envelope) is the format in-toto and Sigstore use. A
signature covers the payload type and the exact payload bytes, so nothing can be
reinterpreted. Agents sign what they observed; this server signs death certificates.
Anyone with the public key can check either one, without trusting KubeProof.

    PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body
"""
import base64
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

ATTESTATION_TYPE = "application/vnd.kubeproof.attestation+json"
CERTIFICATE_TYPE = "application/vnd.kubeproof.certificate+json"
MAX_PAYLOAD = 64 * 1024


class SignatureError(ValueError):
    """The message is safe to show."""


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text, what="value"):
    if not isinstance(text, str):
        raise SignatureError(f"The {what} is missing.")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise SignatureError(f"The {what} is not base64.") from None


def canonical(obj):
    """One exact byte form for a JSON object, so hashes and signatures are repeatable."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def pae(payload_type, body):
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(body), body)


def public_key_from_b64(text):
    raw = unb64(text, "public key")
    if len(raw) != 32:
        raise SignatureError("The public key must be 32 bytes (Ed25519).")
    return Ed25519PublicKey.from_public_bytes(raw)


def key_id(public_raw):
    """A short, stable name for a public key: the first 16 bytes of its SHA-256, in hex."""
    return hashlib.sha256(public_raw).hexdigest()[:32]


def raw_public(public_key):
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign_envelope(private_key, payload_type, payload_obj):
    body = canonical(payload_obj)
    signature = private_key.sign(pae(payload_type, body))
    return {"payloadType": payload_type, "payload": b64(body),
            "signatures": [{"keyid": key_id(raw_public(private_key.public_key())), "sig": b64(signature)}]}


def open_envelope(envelope, public_key, payload_type):
    """Verify a DSSE envelope and return its payload as a dict. Raises SignatureError."""
    if not isinstance(envelope, dict) or envelope.get("payloadType") != payload_type:
        raise SignatureError("This is not a KubeProof envelope of the expected type.")
    body = unb64(envelope.get("payload"), "payload")
    if len(body) > MAX_PAYLOAD:
        raise SignatureError("The payload is too large.")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise SignatureError("The envelope has no signature.")
    message = pae(payload_type, body)
    for entry in signatures[:4]:
        if not isinstance(entry, dict):
            continue
        try:
            public_key.verify(unb64(entry.get("sig"), "signature"), message)
        except (InvalidSignature, SignatureError):
            continue
        try:
            payload = json.loads(body)
        except ValueError:
            raise SignatureError("The payload is not JSON.") from None
        if not isinstance(payload, dict):
            raise SignatureError("The payload is not a JSON object.")
        return payload
    raise SignatureError("No signature on the envelope matches the key.")


def server_key():
    """This server's signing key for death certificates.

    Set KUBEPROOF_SIGNING_KEY to the base64 of a 32-byte seed. Without it, a key is derived
    from SECRET_KEY, so it stays the same across restarts (changing SECRET_KEY changes it too).
    """
    seed_text = settings.KUBEPROOF_SIGNING_KEY
    if seed_text:
        try:
            seed = base64.b64decode(seed_text, validate=True)
        except ValueError:
            seed = b""
        if len(seed) != 32:
            raise ImproperlyConfigured("KUBEPROOF_SIGNING_KEY must be the base64 of exactly 32 random bytes.")
    else:
        seed = hmac.new(settings.SECRET_KEY.encode(), b"kubeproof-signing-v1", hashlib.sha256).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def server_public():
    raw = raw_public(server_key().public_key())
    return {"keyid": key_id(raw), "algorithm": "ed25519", "public_key": b64(raw)}
