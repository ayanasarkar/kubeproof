"""The whole pipeline: read, verify, match, attribute."""
from datetime import datetime, timezone

from django.db import transaction

from . import ca_match, limits, notify, risk, scoring
from .models import Finding
from .parser import label, parse
from .verify import check_signature

MAX_SOURCES = 20


def clean_source(source):
    """Where the credential was found, as one short printable line."""
    text = label(source).strip()[:300] if isinstance(source, str) else ""
    return text or None


def analyze(credential, sample_pem=None, source=None):
    parsed = parse(credential)
    check = check_signature(parsed.token, parsed.issuer)
    signature = check.result
    ca_result, cert, live = ca_match.check(parsed.ca_pem, parsed.server, sample_pem)

    proven = signature == "verified" or (ca_result == "matched" and live)
    expired = parsed.expires_at is not None and parsed.expires_at < datetime.now(timezone.utc)
    if expired and signature != "failed":
        status = "expired"
    elif proven and signature != "failed":
        status = "possibly_live"  # never "live": revocation is not checked
    else:
        status = "unknown"

    level, reasons = risk.assess(parsed, signature, status)
    result = dict(
        type=parsed.type, issuer=parsed.issuer, server=parsed.server, cluster=parsed.cluster,
        expires_at=parsed.expires_at, identity=parsed.identity, signature=signature,
        ca_match=ca_result, status=status, risk=level, risk_reasons=reasons,
        limits=limits.explain(parsed, check, ca_result, bool(sample_pem)),
        proof=check.receipt(parsed.issuer),
        owners=scoring.score(parsed, signature, ca_result, cert, live),
    )
    return save(parsed.fingerprint, result, clean_source(source))


@transaction.atomic
def save(fingerprint, result, source=None):
    """One finding per credential: seeing it again updates it and counts it."""
    finding = Finding.objects.select_for_update().filter(fingerprint=fingerprint).order_by("id").first()
    if finding is None:
        finding = Finding.objects.create(fingerprint=fingerprint,
                                         sources=[source] if source else [], **result)
        notify.finding_saved(finding, previous_risk=None)
        return finding
    previous_risk = finding.risk
    for field, value in result.items():
        setattr(finding, field, value)
    if source and source not in finding.sources:
        finding.sources = (finding.sources + [source])[-MAX_SOURCES:]
    finding.times_seen += 1
    finding.save()  # resolution is kept: a person set it
    notify.finding_saved(finding, previous_risk)
    return finding
