"""A disclosure report a person can send. Built only from stored results."""

SIGNATURE = {
    "verified": "Verified with the issuer's public keys",
    "failed": "Does not match the issuer's public keys",
    "not_checked": "Not checked",
}
CA = {
    "matched": "The server certificate was issued by the CA in the file",
    "no_match": "The server certificate was not issued by the CA in the file",
    "not_checked": "Not checked",
}
TYPES = {"sa_token": "Service account token", "kubeconfig": "Kubeconfig", "eks_token": "EKS token"}


def _line(value):
    """Stored values came from untrusted input: keep each one on a single line."""
    return "".join(c for c in str(value) if c.isprintable())


def _receipt(f):
    proof = f.proof
    if not proof:
        return []
    result = "matched" if f.signature == "verified" else "did NOT match"
    return [
        "",
        "Proof receipt (you can check this yourself, without trusting us):",
        f"  Issuer: {_line(proof['issuer'])}",
        f"  Public keys: {_line(proof['jwks_uri'])}",
        f"  Key ID: {_line(proof['kid']) or 'none in the token'}  Algorithm: {_line(proof['alg'])}",
        f"  Checked at: {_line(proof['checked_at'])} - the signature {result} that key.",
        "  To repeat it: take the token from the place it was found, check that its",
        "  SHA-256 equals the fingerprint above, then verify its signature with any",
        "  JWT library using the public keys at the address above.",
    ]


def build(f):
    cluster = f.cluster
    where = ", ".join(v for v in (cluster["provider"], cluster["name"], cluster["location"]) if v) \
        if cluster else (f.server or "Not identified")
    lines = [
        "Subject: Exposed Kubernetes credential",
        "",
        "Hello, we found a Kubernetes credential that appears to belong to you.",
        "",
        f"Risk: {_line(f.risk).upper()}",
        *[f"  - {_line(r)}" for r in f.risk_reasons],
        "",
        f"Credential type: {TYPES.get(f.type, 'Credential')}",
        f"Fingerprint (SHA-256): {_line(f.fingerprint)}",
        f"Cluster: {_line(where)}",
    ]
    if f.sources:
        lines.append("Found at:")
        lines += [f"  - {_line(s)}" for s in f.sources]
    who = f.identity
    if who and who["kind"] == "service_account":
        lines.append(f"Service account it claims: {_line(who['namespace'])}/{_line(who['name'])}")
    elif who:
        groups = ", ".join(who["groups"]) or "none"
        lines.append(f"User it claims: {_line(who['name'])} (groups: {_line(groups)})")
    lines += [
        f"Expires: {f.expires_at:%d %b %Y %H:%M} UTC" if f.expires_at else "Expires: no expiry found",
        f"Signature: {SIGNATURE[f.signature]}",
        f"CA match: {CA[f.ca_match]}",
        *_receipt(f),
        "",
        "Likely owner:",
    ]
    for owner in f.owners:
        contact = f" Contact: {_line(owner['contact'])}." if owner.get("contact") else ""
        lines.append(f"  - {_line(owner['name'])} ({_line(owner['confidence'])} confidence): "
                     + _line("; ".join(owner["evidence"])) + contact)
    if not f.owners:
        lines.append("  - Unknown. There is not enough evidence to name one.")
    if f.limits:
        lines += ["", "What we could not check:"]
        lines += [f"  - {_line(n)}" for n in f.limits]
    lines += [
        "",
        "What we did not do: we never logged in with this credential.",
        "",
        "What to do: rotate or delete the credential, remove it from where it was",
        "published, and check the cluster's audit logs.",
    ]
    return "\n".join(lines)
