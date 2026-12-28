"""Owners register clusters by proving control of them, never by only claiming them.

Without proof, anyone could register someone else's cluster and receive the
reports about its leaks. There are two proofs, and neither one hands KubeProof
a working credential:

- token: a token minted by the cluster for the audience "kubeproof:<code>".
  The cluster's API server rejects tokens for any other audience, so the
  pasted token cannot be used against it.
- certificate: a short-lived certificate signed by the cluster's CA key with
  the common name "kubeproof:<code>". Only someone holding the CA key can make it.
"""
import base64
import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from django.conf import settings
from django.db import transaction
from django.utils import timezone as dj_timezone

from .models import AgentEnrollment, RegisteredCluster, RegistrationChallenge
from .parser import JWT_SHAPE, LEGACY_ISSUER, cluster_from_issuer, label
from .verify import decode_verified

AUDIENCE_PREFIX = "kubeproof:"
CHALLENGE_LIFETIME = timedelta(hours=1)
CONTACT = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+|https://\S+")
PROOF_LIMIT = 16 * 1024
ENROLLMENT_LIFETIME = timedelta(hours=1)
HIDDEN = (" Their contact is shown once KubeProof can prove the credential came from their cluster; "
          "until then you can send it to them through KubeProof.")


class RegistryError(ValueError):
    """The message is safe to show."""


def audience(nonce):
    return AUDIENCE_PREFIX + nonce


def new_challenge(account):
    RegistrationChallenge.objects.filter(created_at__lt=dj_timezone.now() - CHALLENGE_LIFETIME).delete()
    challenge = RegistrationChallenge.objects.create(account=account, nonce=secrets.token_hex(8))
    return {"nonce": challenge.nonce, "audience": audience(challenge.nonce),
            "expires_at": challenge.created_at + CHALLENGE_LIFETIME}


def ca_fingerprint(cert):
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _certificate(text, what):
    """Read a PEM certificate, or the base64 form a kubeconfig uses."""
    if not isinstance(text, str) or not text.strip() or len(text) > PROOF_LIMIT:
        raise RegistryError(f"Paste the {what}.")
    data = text.strip().encode()
    if not data.startswith(b"-----BEGIN"):
        try:
            data = base64.b64decode(data, validate=True)
        except ValueError:
            raise RegistryError(f"The {what} is not a PEM certificate.") from None
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        raise RegistryError(f"The {what} is not a PEM certificate.") from None


def _prove_token(token, expected_audience):
    if not isinstance(token, str) or len(token) > PROOF_LIMIT or not JWT_SHAPE.fullmatch(token.strip()):
        raise RegistryError("Paste the token that kubectl printed.")
    token = token.strip()
    try:
        issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
    except jwt.PyJWTError:
        raise RegistryError("Paste the token that kubectl printed.") from None
    if not isinstance(issuer, str) or issuer == LEGACY_ISSUER:
        raise RegistryError("This token has no public issuer. Use the CA certificate method instead.")
    local = settings.LOCAL_JWKS_FILE and issuer == settings.LOCAL_JWKS_ISSUER
    if not (cluster_from_issuer(issuer) or local):
        raise RegistryError("Only GKE, EKS and AKS clusters can register with a token. "
                            "For other clusters, use the CA certificate method.")
    try:
        decode_verified(token, issuer, audience=expected_audience, leeway=30,
                        options={"require": ["exp", "aud", "iss"]})
    except jwt.InvalidAudienceError:
        raise RegistryError(f"The token was not made for this code. Use --audience {expected_audience}") from None
    except jwt.ExpiredSignatureError:
        raise RegistryError("The token has expired. Make a new one.") from None
    except Exception:
        raise RegistryError("The token's signature does not match the cluster's public keys.") from None
    return issuer


def _prove_certificate(ca_text, proof_text, expected_audience):
    ca = _certificate(ca_text, "CA certificate")
    proof = _certificate(proof_text, "signed certificate")
    try:
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError
    except (x509.ExtensionNotFound, ValueError):
        raise RegistryError("The first certificate is not a CA certificate.") from None
    try:
        proof.verify_directly_issued_by(ca)
    except Exception:
        raise RegistryError("The signed certificate was not signed by this CA.") from None
    names = [a.value for a in proof.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if names != [expected_audience]:
        raise RegistryError(f"The signed certificate's common name must be exactly {expected_audience}")
    now = datetime.now(timezone.utc)
    if not proof.not_valid_before_utc <= now <= proof.not_valid_after_utc:
        raise RegistryError("The signed certificate is not valid right now.")
    return ca_fingerprint(ca)


@transaction.atomic
def register(context, data):
    owner_name = label(data.get("owner_name")).strip()[:120]
    contact = label(data.get("contact")).strip()[:254]
    method = data.get("method")
    if not owner_name:
        raise RegistryError("Give the owner's name.")
    if not CONTACT.fullmatch(contact):
        raise RegistryError("Give an email address or an https link where reports should go.")
    nonce = data.get("nonce") if isinstance(data.get("nonce"), str) else ""
    challenge = RegistrationChallenge.objects.select_for_update().filter(account=context.account, nonce=nonce).first()
    if challenge is None or challenge.created_at < dj_timezone.now() - CHALLENGE_LIFETIME:
        raise RegistryError("This code has expired or was already used. Get a new one.")
    expected = audience(nonce)
    if method == RegisteredCluster.Method.TOKEN:
        fields = {"issuer": _prove_token(data.get("proof"), expected)}
    elif method == RegisteredCluster.Method.CERTIFICATE:
        fields = {"ca_fingerprint": _prove_certificate(data.get("ca_certificate"), data.get("proof"), expected)}
    else:
        raise RegistryError("method must be token or certificate.")
    challenge.delete()  # one code, one registration
    entry, _ = RegisteredCluster.objects.update_or_create(
        workspace=context.workspace, method=method, **fields,
        defaults={"owner_name": owner_name, "contact": contact, "account": context.account})
    return entry


def matches(cluster, finding):
    """Does this finding come from this registered cluster (by issuer or by CA)?"""
    if cluster.issuer and finding.issuer == cluster.issuer and finding.signature != "failed":
        return True
    return bool(cluster.ca_fingerprint) and (finding.claims or {}).get("ca_fingerprint") == cluster.ca_fingerprint


def clusters_for(finding):
    """Every registered cluster this finding comes from."""
    found = []
    if finding.issuer and finding.signature != "failed":
        found += list(RegisteredCluster.objects.filter(issuer=finding.issuer)[:5])
    if fingerprint := (finding.claims or {}).get("ca_fingerprint"):
        found += list(RegisteredCluster.objects.filter(ca_fingerprint=fingerprint)[:5])
    return found


def proven_match(cluster, finding):
    """Strong evidence that whoever holds this credential holds a real one from this cluster."""
    if cluster.issuer and finding.issuer == cluster.issuer:
        return finding.signature == "verified"
    claims = finding.claims or {}
    return bool(claims.get("cert_signed_by_ca")) or (finding.ca_match == "matched" and
                                                     (finding.liveness_evidence or {}).get("ca_live", False))


def new_enrollment(cluster):
    """A one-time code for a new agent in this cluster. Only its hash is stored."""
    code = "kpe_" + secrets.token_urlsafe(24)
    AgentEnrollment.objects.filter(cluster=cluster, used_at__isnull=True,
                                   created_at__lt=dj_timezone.now() - ENROLLMENT_LIFETIME).delete()
    entry = AgentEnrollment.objects.create(cluster=cluster, code_hash=hashlib.sha256(code.encode()).hexdigest())
    return code, entry.created_at + ENROLLMENT_LIFETIME


def owners_for(parsed, signature, ca_result, live):
    """Registered owners that match this credential: (name, contact, confidence, evidence, cluster id).

    The contact is given only with proof that the credential really came from the cluster: a
    verified signature, or a client certificate signed by the registered CA, or the live server
    matching the CA. Otherwise anyone could paste a made-up token with a registered issuer, or a
    copied CA certificate, and collect owners' addresses.
    """
    found = []
    if parsed.issuer and signature != "failed":
        verified = signature == "verified"
        for entry in RegisteredCluster.objects.filter(issuer=parsed.issuer)[:5]:
            found.append((entry.owner_name, entry.contact if verified else None, "high" if verified else "medium",
                          "Registered by its owner, who proved they control this cluster's signing key"
                          + ("" if verified else ". This token's signature was not checked." + HIDDEN), entry.id))
    if parsed.ca_pem:
        try:
            fingerprint = ca_fingerprint(x509.load_pem_x509_certificate(parsed.ca_pem))
        except ValueError:
            fingerprint = None
        for entry in RegisteredCluster.objects.filter(ca_fingerprint=fingerprint)[:5] if fingerprint else []:
            signed = bool(parsed.claims.get("cert_signed_by_ca"))
            proven = (ca_result == "matched" and live) or signed
            how = (" The client certificate in the file was signed by that CA." if signed else
                   " The live API server presents a certificate from that CA." if proven else
                   ". A CA certificate is not secret, so this file could be a copy." + HIDDEN)
            found.append((entry.owner_name, entry.contact if proven else None, "high" if proven else "medium",
                          "The kubeconfig's CA certificate is registered to this owner, who proved they hold its key"
                          + how, entry.id))
    return found
