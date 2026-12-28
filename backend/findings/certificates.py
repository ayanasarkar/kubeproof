"""Death certificates: signed proof that a leaked credential no longer works.

The finder can hand the link to anyone. The certificate holds no secret: the
credential's fingerprint, its cluster, how its death was proven (and, when the
owner's agent proved it, the agent's own signed observation), and where the event
sits in the workspace's hash chain. It is a DSSE envelope signed by this server's
Ed25519 key, which GET /api/keys/ publishes.
"""
import secrets

from .models import DeathCertificate
from .signing import CERTIFICATE_TYPE, server_key, server_public, sign_envelope

STATEMENT_TYPE = "urn:kubeproof:death-certificate:v1"


def _cluster(finding):
    c = finding.cluster or {}
    return {k: c.get(k, "") for k in ("provider", "project", "location", "name")} if c else None


def statement(finding, ledger_entry, evidence):
    seconds = int((finding.dead_at - finding.created_at).total_seconds()) if finding.dead_at else None
    return {
        "_type": STATEMENT_TYPE,
        "subject": {
            "fingerprint": finding.fingerprint, "fingerprint_kind": finding.fingerprint_kind,
            "credential_type": finding.type, "secret_kind": finding.secret_kind,
            "issuer": finding.issuer, "cluster": _cluster(finding),
        },
        "verdict": "dead",
        "proven_by": finding.liveness_source,
        "reasons": finding.liveness_reasons,
        "evidence": evidence or {},
        "first_seen": finding.created_at.isoformat(),
        "dead_at": finding.dead_at.isoformat() if finding.dead_at else None,
        "time_to_dead_seconds": seconds,
        "ledger": {"seq": ledger_entry.seq, "entry_hash": ledger_entry.entry_hash,
                   "prev_hash": ledger_entry.prev_hash},
        "signed_by": server_public()["keyid"],
        "logged_in_with_the_credential": False,
    }


def issue(finding, ledger_entry, evidence):
    envelope = sign_envelope(server_key(), CERTIFICATE_TYPE, statement(finding, ledger_entry, evidence))
    certificate, _ = DeathCertificate.objects.update_or_create(
        finding=finding, defaults={"envelope": envelope, "public_id": secrets.token_urlsafe(18),
                                   "revoked_at": None, "revoked_reason": ""})
    return certificate


def revoke(finding, when, reason):
    DeathCertificate.objects.filter(finding=finding, revoked_at__isnull=True).update(
        revoked_at=when, revoked_reason=reason[:300])
