"""The whole pipeline: read, verify, match, attribute."""
from datetime import datetime, timezone

from . import ca_match, scoring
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

    return Finding.objects.create(
        type=parsed.type, fingerprint=parsed.fingerprint, issuer=parsed.issuer,
        server=parsed.server, cluster=parsed.cluster, expires_at=parsed.expires_at,
        signature=signature, ca_match=ca_result, status=status,
        owners=scoring.score(parsed, signature, ca_result, cert, live),
    )
