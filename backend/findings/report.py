"""A disclosure report a person can send. Built only from stored results."""
from . import liveness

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
LIVENESS = {
    "dead": "DEAD: proven to no longer work",
    "defanged": "DEFANGED: it still logs in, but may do nothing",
    "live": "LIVE: the cluster's owner confirmed it still works",
    "live_unrevocable": "LIVE AND CANNOT BE REVOKED: an admin certificate whose CA is still trusted",
    "possibly_live": "POSSIBLY LIVE: proven real and unexpired, not yet confirmed either way",
    "unknown": "UNKNOWN: nothing public shows whether it still works",
    "invalid": "INVALID: it never worked",
    "no_secret": "NOTHING TO KILL: it holds no usable secret",
}
CONFIRM = {"public": "KubeProof confirms this from outside", "agent": "your KubeProof agent confirms this",
           "time": "it dies on its own", "none": "nobody can confirm this without using it"}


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


def _fingerprint(f):
    if f.fingerprint_kind == "keyed":
        return [f"Fingerprint (keyed): {_line(f.fingerprint)}",
                "  Static tokens and passwords can be short enough to guess back from a plain hash, so this one",
                "  is keyed with a secret only this KubeProof server has."]
    return [f"Fingerprint (SHA-256): {_line(f.fingerprint)}"]


def _liveness(f, base_url):
    lines = ["", f"Is it still alive? {LIVENESS.get(f.liveness, f.liveness)}"]
    lines += [f"  - {_line(r)}" for r in f.liveness_reasons]
    certificate = getattr(f, "certificate", None)
    if certificate is not None and not certificate.revoked_at:
        lines.append(f"  Death certificate: {base_url.rstrip('/')}/certificates/{certificate.public_id}")
    return lines


def _kill_plan(f):
    lines = ["", "How to kill it:"]
    for n, s in enumerate(liveness.kill_plan(f), 1):
        lines.append(f"  {n}. {_line(s['do'])} ({CONFIRM.get(s['confirm'], s['confirm'])})")
    return lines


def build(f, base_url=""):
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
        *_fingerprint(f),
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
        *_liveness(f, base_url),
        *_kill_plan(f),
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
        "Also check the cluster's audit logs for anything this credential did while it was exposed.",
        "With the KubeProof agent in your cluster, it can confirm the kill and give you a signed",
        "death certificate, without anyone using the credential.",
    ]
    return "\n".join(lines)
