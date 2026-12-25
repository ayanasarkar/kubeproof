"""How urgent is this leak? Plain rules, and every answer gives its reasons."""
from .parser import ADMIN_GROUPS

LEVELS = ["low", "medium", "high", "critical"]


def assess(parsed, signature, status):
    """Return (level, reasons)."""
    if signature == "failed":
        return "low", ["The signature does not match the issuer's keys, so it is likely altered or forged."]
    if status == "expired":
        return "low", ["It has expired, so it should no longer work."]

    level, reasons = "medium", []

    def raise_to(new, reason):
        nonlocal level
        level = max(level, new, key=LEVELS.index)
        reasons.append(reason)

    who = parsed.identity or {}
    for group in who.get("groups", []):
        if group in ADMIN_GROUPS:
            raise_to("critical", f"The client certificate is in the group {group}, which has full control of a cluster.")
    if who.get("namespace") == "kube-system":
        raise_to("high", "It claims a service account in kube-system, where the powerful accounts live.")
    if status == "possibly_live":
        raise_to("high", "It was proven to belong to a real cluster and has not expired.")
    if parsed.type == "sa_token" and parsed.expires_at is None:
        raise_to("high", "The token has no expiry, so it works until someone deletes it.")
    if not reasons:
        reasons.append("Nothing proves it is live. Treat it as real until it is rotated.")
    return level, reasons
