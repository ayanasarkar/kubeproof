"""Every change to a finding's fate goes through here.

A change of verdict is saved on the finding, written to the workspace's hash chain,
added to the finding's timeline, and announced (n8n). A death gets a signed certificate.
"""
import hashlib

from django.db import transaction

from . import certificates, ledger, notify
from .liveness import DEAD, now
from .models import FindingEvent
from .signing import canonical


def _body(finding, kind, **extra):
    return {"finding": finding.id, "fingerprint": finding.fingerprint, "kind": kind,
            "at": now().isoformat(), **extra}


@transaction.atomic
def record(finding, kind, detail, **extra):
    """Something happened that does not change the verdict (a check, a disclosure)."""
    entry = ledger.append(finding.workspace, kind, _body(finding, kind, detail=detail, **extra))
    return FindingEvent.objects.create(finding=finding, kind=kind, detail=detail[:500], ledger_hash=entry.entry_hash)


@transaction.atomic
def transition(finding, liveness, source, reasons, kind, detail="", evidence=None):
    """Move a finding to a new verdict. Returns True if it changed."""
    old, at = finding.liveness, now()
    finding.liveness_checked_at = at
    if (old, finding.liveness_source, finding.liveness_reasons) == (liveness, source, reasons):
        finding.save(update_fields=["liveness_checked_at", "liveness_evidence"])
        return False
    finding.liveness, finding.liveness_source, finding.liveness_reasons = liveness, source, reasons
    if liveness == DEAD and old != DEAD:
        finding.dead_at = at
    elif liveness != DEAD:
        finding.dead_at = None
    finding.save()
    # The evidence itself goes in the certificate; the chain keeps its hash, which ties the two together.
    entry = ledger.append(finding.workspace, "liveness", _body(
        finding, "liveness", **{"from": old, "to": liveness, "source": source, "reasons": reasons},
        evidence_sha256=hashlib.sha256(canonical(evidence or {})).hexdigest()))
    FindingEvent.objects.create(finding=finding, kind=kind, liveness_from=old, liveness_to=liveness,
                                detail=(detail or (reasons[0] if reasons else ""))[:500],
                                ledger_hash=entry.entry_hash)
    if liveness == DEAD:
        certificates.issue(finding, entry, evidence)
    elif old == DEAD:
        certificates.revoke(finding, at, "The owner's cluster later showed it still works.")
    notify.liveness_changed(finding, old)
    return True
