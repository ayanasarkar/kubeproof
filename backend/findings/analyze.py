"""The whole pipeline: read, verify, match, attribute."""
from datetime import datetime, timezone

from django.db import transaction

from . import ca_match, risk, scoring
from .models import Finding
from .parser import parse
from .verify import verify_signature


def analyze(credential, sample_pem=None):
    parsed = parse(credential)
    signature = verify_signature(parsed.token, parsed.issuer) if parsed.token else "not_checked"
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
        owners=scoring.score(parsed, signature, ca_result, cert, live),
    )
    return save(parsed.fingerprint, result)


@transaction.atomic
def save(fingerprint, result):
    """One finding per credential: seeing it again updates it and counts it."""
    finding = Finding.objects.select_for_update().filter(fingerprint=fingerprint).order_by("id").first()
    if finding is None:
        return Finding.objects.create(fingerprint=fingerprint, **result)
    for field, value in result.items():
        setattr(finding, field, value)
    finding.times_seen += 1
    finding.save()  # resolution is kept: a person set it
    return finding
