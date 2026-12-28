"""The whole pipeline: read, verify, match, attribute, and decide whether it is still alive."""
from datetime import datetime, timezone

from django.db import transaction

from . import ca_match, fingerprints, ledger, limits, liveness, notify, risk, scoring
from .models import Finding, FindingEvent
from .parser import label, parse
from .verify import check_signature

MAX_SOURCES = 20


def clean_source(source):
    """Where the credential was found, as one short printable line."""
    text = label(source).strip()[:300] if isinstance(source, str) else ""
    return text or None


def analyze(credential, sample_pem=None, source=None, workspace=None):
    if workspace is None:
        from .auth import local_workspace
        workspace = local_workspace()
    parsed = parse(credential)
    check = check_signature(parsed.token, parsed.issuer)
    signature = check.result
    ca_result, cert, live = ca_match.check(parsed.ca_pem, parsed.server, sample_pem)

    proven = signature == "verified" or (ca_result == "matched" and live)
    expired = parsed.expires_at is not None and parsed.expires_at < datetime.now(timezone.utc)
    if expired and signature != "failed":
        status = "expired"
    elif proven and signature != "failed":
        status = "possibly_live"  # "live" needs the owner's own cluster to say so
    else:
        status = "unknown"

    level, reasons = risk.assess(parsed, signature, status)
    fingerprint, kind = fingerprints.of(parsed.secret, parsed.secret_value or credential.strip())
    state, source_of_state, state_reasons = liveness.initial(parsed, signature, status, ca_result, live)
    evidence = {}
    if parsed.ca_pem:
        evidence["ca_pem"] = parsed.ca_pem.decode("ascii", "replace")
        evidence["ca_live"] = bool(ca_result == "matched" and live)
    match = {}
    if (value := fingerprints.match_value(parsed)) is not None:
        salt = fingerprints.new_salt()
        match = {"match_salt": salt, "match_hash": fingerprints.match_hash(salt, value)}
    result = dict(
        type=parsed.type, secret_kind=parsed.secret, fingerprint_kind=kind,
        issuer=parsed.issuer, server=parsed.server, cluster=parsed.cluster,
        expires_at=parsed.expires_at, identity=parsed.identity, claims=parsed.claims or None,
        signature=signature, ca_match=ca_result, status=status, risk=level, risk_reasons=reasons,
        limits=limits.explain(parsed, check, ca_result, bool(sample_pem)),
        proof=check.receipt(parsed.issuer),
        owners=scoring.score(parsed, signature, ca_result, cert, live),
    )
    return save(workspace, fingerprint, result, (state, source_of_state, state_reasons), evidence, match,
                clean_source(source))


@transaction.atomic
def save(workspace, fingerprint, result, verdict, evidence, match, source=None):
    """One finding per credential per workspace: seeing it again updates it and counts it."""
    finding = Finding.objects.select_for_update().filter(workspace=workspace, fingerprint=fingerprint).first()
    state, state_source, state_reasons = verdict
    if finding is None:
        finding = Finding.objects.create(
            workspace=workspace, fingerprint=fingerprint, sources=[source] if source else [],
            liveness=state, liveness_source=state_source, liveness_reasons=state_reasons,
            liveness_evidence=evidence, liveness_checked_at=liveness.now(),
            dead_at=liveness.now() if state == liveness.DEAD else None, **match, **result)
        entry = ledger.append(workspace, "found", {
            "finding": finding.id, "fingerprint": fingerprint, "liveness": state, "risk": finding.risk,
            "at": finding.created_at.isoformat()})
        FindingEvent.objects.create(finding=finding, kind="found", liveness_to=state, ledger_hash=entry.entry_hash,
                                    detail=f"Found{' at ' + source if source else ''}. " + (state_reasons[0] if state_reasons else ""))
        notify.finding_saved(finding, previous_risk=None)
        return finding
    previous_risk = finding.risk
    for field, value in result.items():
        setattr(finding, field, value)
    if not finding.match_hash and match:
        finding.match_salt, finding.match_hash = match["match_salt"], match["match_hash"]
    finding.liveness_evidence = {**(finding.liveness_evidence or {}), **evidence}
    old = (finding.liveness, finding.liveness_source, finding.liveness_reasons)
    if source and source not in finding.sources:
        finding.sources = (finding.sources + [source])[-MAX_SOURCES:]
    finding.times_seen += 1
    finding.save()  # resolution is kept: a person set it
    new = liveness.merge(old, verdict)
    if new != old:
        from .lifecycle import transition
        transition(finding, *new, kind="reanalyzed")
    notify.finding_saved(finding, previous_risk)
    return finding
