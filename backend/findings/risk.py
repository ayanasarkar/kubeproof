"""How urgent is this leak? Plain rules, and every answer gives its reasons."""
from .parser import ADMIN_GROUPS

LEVELS = ["low", "medium", "high", "critical"]


def _where(parsed):
    return parsed.server or "the address in the file"


def assess(parsed, signature, status):
    """Return (level, reasons)."""
    if signature == "failed":
        return "low", ["The signature does not match the issuer's keys, so it is likely altered or forged."]
    if status == "expired":
        return "low", ["It has expired, so it should no longer work."]
    if parsed.secret == "none":
        how = f"it runs the {parsed.auth_command} command to get a fresh token each time" \
            if parsed.auth_command else "it holds no token, key or password"
        return "low", [f"The file contains no secret: {how}. Nobody can use it without the owner's own login. "
                       "It still shows which cluster exists and where."]
    if parsed.secret == "client_cert_no_key":
        where = f" (it points to {parsed.key_file})" if parsed.key_file else ""
        return "low", [f"It has a client certificate but not its private key{where}, "
                       "so it cannot be used to log in by itself."]
    if parsed.local.startswith("dev_tool:"):
        tool = parsed.local.split(":", 1)[1]
        return "low", [f"The cluster is named like a {tool} test cluster and the server is {_where(parsed)}: "
                       "it runs on someone's own computer and cannot be reached from the internet."]

    level, reasons = "medium", []

    def raise_to(new, reason):
        nonlocal level
        level = max(level, new, key=LEVELS.index)
        reasons.append(reason)

    who = parsed.identity or {}
    for group in who.get("groups", []):
        if group in ADMIN_GROUPS:
            raise_to("critical", f"The client certificate is in the group {group}, which has full control of a "
                                 "cluster. Kubernetes has no way to revoke a client certificate, so it works until it "
                                 "expires or the cluster's CA is replaced.")
    if who.get("namespace") == "kube-system":
        raise_to("high", "It claims a service account in kube-system, where the powerful accounts live.")
    if status == "possibly_live":
        raise_to("high", "It was proven to belong to a real cluster and has not expired.")

    secret = parsed.secret
    if secret == "jwt" and parsed.expires_at is None:
        raise_to("high", "The token has no expiry, so it works until someone deletes it.")
    elif secret == "static_token":
        raise_to("high", "It is a static token. These carry no expiry, so it may work until someone removes it "
                         "from the server.")
    elif secret == "bootstrap_token":
        raise_to("medium", "It looks like a bootstrap token, which lets a machine join the cluster as a node. "
                           "These usually expire after 24 hours, but that cannot be checked from here.")
    elif secret == "oidc_refresh_token":
        raise_to("high", "It holds an OIDC refresh token, which can be traded for new tokens until the login "
                         "provider revokes it.")
    elif secret == "eks_token":
        raise_to("high", "It is an EKS token signed with an AWS key. It stops working 15 minutes after it was "
                         "made, and that time has not passed yet.")
    elif secret == "basic_auth":
        raise_to("medium", "It holds a username and password. Kubernetes removed password login in version 1.19, "
                           "so it only works on old clusters.")
    elif secret in ("oidc_id_token", "access_token") and parsed.expires_at is None:
        raise_to("medium", "It holds a login token with no expiry we can read.")

    if parsed.local == "loopback":
        reasons.append(f"The server is {_where(parsed)}, the machine that wrote the file. Tools like k3s write "
                       "this address, and the credential still works against that server's real address.")
    elif parsed.local == "private":
        reasons.append(f"The server {_where(parsed)} is on a private network, so it can only be reached from "
                       "inside that network.")
    if not reasons:
        reasons.append("Nothing proves it is live. Treat it as real until it is rotated.")
    return level, reasons
