"""What KubeProof could not check, and why. Said plainly, so nobody reads more into a result."""
from urllib.parse import urlsplit

from django.conf import settings

from .parser import LEGACY_ISSUER

UNSIGNED = {
    "static_token": "a static token",
    "bootstrap_token": "a bootstrap token",
    "basic_auth": "a password",
    "oidc_refresh_token": "an OIDC refresh token",
    "access_token": "a cloud access token",
}


def explain(parsed, check, ca_result, sample_given):
    """Return a list of plain sentences."""
    notes = []
    secret = parsed.secret
    if parsed.token:
        reason = check.reason
        if reason == "legacy_issuer" or parsed.issuer == LEGACY_ISSUER:
            notes.append("This is a legacy service account token. Kubernetes publishes no public keys for these, "
                         "so its signature cannot be checked from outside the cluster.")
        elif reason == "unknown_issuer":
            notes.append(f"The issuer {parsed.issuer} is not a GKE, EKS or AKS address. KubeProof only fetches "
                         "public keys from those, so the signature was not checked. Self-managed clusters rarely "
                         "publish their keys.")
        elif reason == "keys_unavailable":
            notes.append("The issuer's public keys could not be fetched, so the signature was not checked. "
                         "The cluster may have been deleted, or the provider did not answer. Try again later.")
        elif reason == "unknown_key":
            notes.append("The key that signed this token is no longer in the issuer's public key list. The key "
                         "may have been rotated, so this is not proof of a forgery.")
    elif secret in UNSIGNED:
        notes.append(f"It is {UNSIGNED[secret]}, which is not signed, so there is nothing to check it against "
                     "without using it.")
    elif secret == "eks_token":
        notes.append("EKS tokens are signed by AWS with a secret key. They cannot be checked without sending "
                     "them to AWS, which would mean using them.")
    elif secret == "oidc_id_token":
        notes.append("It is a login token from an identity provider, not a Kubernetes token, so its signature "
                     "was not checked.")

    if parsed.type == "kubeconfig" and parsed.ca_pem is None and secret != "none":
        notes.append("The kubeconfig has no CA certificate, so the server could not be compared with it.")
    elif parsed.ca_pem is not None and ca_result == "not_checked":
        host = urlsplit(parsed.server).hostname if parsed.server else None
        if not sample_given and host not in settings.ALLOWED_TEST_HOSTS:
            notes.append("The API server's certificate was not fetched: KubeProof only connects to servers on its "
                         "own allow list. Add the server's certificate on the Analyze page to compare it with the CA in the file.")
        else:
            notes.append("The server certificate could not be read, so it was not compared with the CA.")

    if parsed.cluster_from_names:
        notes.append("The cluster details come from names written in the file. Anyone can write those, so they "
                     "are hints, not proof.")
    if secret not in ("none", "client_cert_no_key"):
        notes.append("KubeProof never logs in with it, so it cannot see whether it was revoked from outside. "
                     "It re-checks public signs (expiry, the issuer's keys, the server's CA) over time, and the "
                     "cluster's owner can check it from inside, and see what it may do, with the KubeProof agent.")
    return notes
