"""Is a leaked credential still alive, and how do we know? Never by using it.

Three kinds of evidence, strongest last:

- time: the credential has expired. Kubernetes refuses it after that.
- public: what the cluster publishes. A signing key removed from the issuer's public
  key list, an issuer page that is gone because the cluster was deleted, or an API
  server that now presents a certificate from a different CA. A public sign must be
  seen on two checks, DEAD_CONFIRM_SECONDS apart, before KubeProof says "dead": a
  provider having a bad minute must never kill a finding that is still dangerous.
- owner: the cluster's owner runs kubeproof-agent, which looks inside its own cluster
  (does the pod, the Secret, the service account still exist with the same UID? what
  may this identity do?) and signs what it saw.

The one error KubeProof must never make is calling a live credential dead.
"""
from datetime import datetime, timezone

from django.conf import settings

from . import ca_match, verify
from .parser import ADMIN_GROUPS

L = "dead", "defanged", "live", "live_unrevocable", "possibly_live", "unknown", "invalid", "no_secret"
DEAD, DEFANGED, LIVE, LIVE_UNREVOCABLE, POSSIBLY_LIVE, UNKNOWN, INVALID, NO_SECRET = L
OPEN = {DEFANGED, LIVE, LIVE_UNREVOCABLE, POSSIBLY_LIVE, UNKNOWN}  # states worth checking again

SIGNALS = {
    "key_removed": "The cluster's issuer no longer publishes the key that signed it (key ID {kid}), so the "
                   "API server rejects it.",
    "issuer_gone": "The cluster's issuer page is gone (HTTP {code}): the cluster was deleted.",
    "ca_replaced": "The API server now presents a certificate from a different CA, so certificates from the "
                   "leaked CA are no longer trusted.",
}


def now():
    return datetime.now(timezone.utc)


def _when(moment):
    return f"{moment:%d %b %Y %H:%M} UTC"


def is_admin(identity):
    return any(g in ADMIN_GROUPS for g in (identity or {}).get("groups", []))


def initial(parsed, signature, status, ca_result, live):
    """The verdict when a credential is first analyzed: (liveness, source, reasons)."""
    if parsed.secret in ("none", "client_cert_no_key"):
        return NO_SECRET, "", ["Nothing in it can log in by itself, so there is nothing to kill."]
    if signature == "failed":
        return INVALID, "public", ["Its signature does not match the issuer's public keys, so it never worked."]
    if parsed.expires_at is not None and parsed.expires_at <= now():
        return DEAD, "time", [f"It expired on {_when(parsed.expires_at)}. Kubernetes refuses it after that."]
    if ca_result == "matched" and live and is_admin(parsed.identity):
        return LIVE_UNREVOCABLE, "public", [
            "The API server still presents a certificate from the CA in the file, and Kubernetes cannot revoke "
            "a client certificate. It works until it expires or the cluster's CA is replaced."]
    if status == "possibly_live":
        return POSSIBLY_LIVE, "public", [
            "It is proven to come from a real cluster and has not expired. Nothing public shows it was revoked; "
            "the cluster's owner can confirm with the KubeProof agent."]
    if is_admin(parsed.identity):
        return UNKNOWN, "", ["An admin client certificate: Kubernetes cannot revoke it, so assume it works until "
                             "the cluster's owner proves otherwise."]
    return UNKNOWN, "", ["Nothing public can show whether it still works. The cluster's owner can check it "
                         "inside their cluster with the KubeProof agent."]


def merge(old, new):
    """Seeing a credential again must not undo what was proven about it.

    new and old are (liveness, source, reasons). A new proof of death always wins;
    an old death or an old answer from the owner's own cluster is kept.
    """
    if new[0] == DEAD:
        return new
    if old[0] == DEAD or old[1] == "owner":
        return old
    return new


# --- public re-checks --------------------------------------------------------------

def _observe(evidence, name, at, **details):
    signals = evidence.setdefault("signals", {})
    seen = signals.get(name)
    if seen is None:
        signals[name] = {"first_seen": at.isoformat(), "last_seen": at.isoformat(), "count": 1, **details}
    else:
        seen.update(last_seen=at.isoformat(), count=seen["count"] + 1, **details)
    return signals[name]


def _clear(evidence, *names):
    for name in names:
        evidence.get("signals", {}).pop(name, None)


def _confirmed(signal, at):
    first = datetime.fromisoformat(signal["first_seen"])
    return signal["count"] >= 2 and (at - first).total_seconds() >= settings.DEAD_CONFIRM_SECONDS


def recheck_public(finding, at=None):
    """Check the public signals again. Returns (liveness, source, reasons, evidence) when the
    verdict should change, else None. finding.liveness_evidence is updated in place."""
    at = at or now()
    evidence = finding.liveness_evidence if isinstance(finding.liveness_evidence, dict) else {}
    finding.liveness_evidence = evidence
    evidence["last_public_check"] = at.isoformat()
    evidence.pop("last_error", None)
    if finding.liveness in (DEAD, INVALID, NO_SECRET):
        return None

    if finding.expires_at is not None and finding.expires_at <= at:
        return DEAD, "time", [f"It expired on {_when(finding.expires_at)}. Kubernetes refuses it after that."], \
            {"signal": "expired", "expires_at": finding.expires_at.isoformat()}

    kid = (finding.proof or {}).get("kid") if finding.signature == "verified" else None
    if kid and finding.issuer:
        try:
            kids = verify.current_kids(finding.issuer)
        except verify.HttpStatus as error:
            if error.code in verify.GONE:
                _observe(evidence, "issuer_gone", at, code=error.code, issuer=finding.issuer)
            else:
                evidence["last_error"] = f"The issuer answered HTTP {error.code}; nothing was concluded."
        except Exception:
            evidence["last_error"] = "The issuer's public keys could not be fetched; nothing was concluded."
        else:
            if kids is not None and kid not in kids:
                _observe(evidence, "key_removed", at, kid=kid, jwks_uri=(finding.proof or {}).get("jwks_uri", ""))
                _clear(evidence, "issuer_gone")
            elif kids is not None:
                _clear(evidence, "key_removed", "issuer_gone")

    ca_pem = evidence.get("ca_pem")
    if finding.ca_match == "matched" and ca_pem and finding.server:
        server_cert = ca_match.fetch_server_cert(finding.server)
        if server_cert is not None:
            if ca_match.match(ca_pem.encode(), server_cert) == "no_match":
                _observe(evidence, "ca_replaced", at, server=finding.server)
            else:
                _clear(evidence, "ca_replaced")
                not_expired = finding.expires_at is None or finding.expires_at > at
                if is_admin(finding.identity) and not_expired and finding.liveness != LIVE_UNREVOCABLE \
                        and finding.liveness_source != "owner":
                    return LIVE_UNREVOCABLE, "public", [
                        "The API server still presents a certificate from the leaked CA, and Kubernetes cannot "
                        "revoke a client certificate."], {"signal": "ca_still_trusted", "server": finding.server}

    for name, signal in evidence.get("signals", {}).items():
        if _confirmed(signal, at):
            reason = SIGNALS[name].format(**{k: signal.get(k, "") for k in ("kid", "code")})
            reason += f" Seen on {signal['count']} checks since {_when(datetime.fromisoformat(signal['first_seen']))}."
            return DEAD, "public", [reason], {"signal": name, **signal}
    return None


TOKEN_CACHE_SECONDS = 10  # kube-apiserver keeps a successful token login this long


def owner_pending(finding):
    """The owner's agent saw it dead once, but that is not confirmed yet: {first_seen, ...} or None."""
    if finding.liveness == DEAD:
        return None
    pending = (finding.liveness_evidence or {}).get("owner_dead") if isinstance(finding.liveness_evidence, dict) else None
    return pending if isinstance(pending, dict) and pending.get("first_seen") else None


def owner_confirmed(pending, at):
    first = datetime.fromisoformat(pending["first_seen"])
    return (at - first).total_seconds() >= settings.OWNER_DEAD_CONFIRM_SECONDS


def pending_note(finding):
    """A sentence about a sign of death that has not been confirmed yet, or ''."""
    if owner_pending(finding):
        return (f"The owner's cluster no longer has what this credential needs. Kubernetes can keep accepting a "
                f"token for up to {TOKEN_CACHE_SECONDS} seconds after that (it caches logins), so KubeProof calls it "
                f"dead only when the agent sees the same again at least {settings.OWNER_DEAD_CONFIRM_SECONDS} "
                f"seconds later.")
    signals = (finding.liveness_evidence or {}).get("signals", {}) if finding.liveness != DEAD else {}
    for name, signal in signals.items():
        wait = max(settings.DEAD_CONFIRM_SECONDS // 60, 1)
        return (SIGNALS[name].format(**{k: signal.get(k, "") for k in ("kid", "code")}) +
                f" KubeProof calls it dead once a second check, at least {wait} minute(s) later, sees the same.")
    return ""


# --- what the owner's agent can check --------------------------------------------

def agent_check(finding):
    """What the owner's agent should look at for this finding, or None if it can't help."""
    if finding.liveness in (DEAD, INVALID, NO_SECRET):
        return None
    if finding.expires_at is not None and finding.expires_at <= now():
        return None
    claims, who = finding.claims or {}, finding.identity or {}
    kind = None
    if finding.secret_kind == "jwt":
        for name, candidate in (("pod", "bound_pod"), ("secret", "bound_secret"), ("node", "bound_node")):
            if claims.get(name):
                kind = candidate
                break
        else:
            if claims.get("legacy_secret"):
                kind = "legacy_secret"
            elif claims.get("serviceaccount") or (who.get("kind") == "service_account" and who.get("name")):
                kind = "service_account"
    elif finding.secret_kind == "bootstrap_token" and claims.get("bootstrap_token_id"):
        kind = "bootstrap"
    elif finding.secret_kind == "client_cert" and claims.get("ca_fingerprint"):
        kind = "client_cert"
    if kind is None:
        return None
    account = claims.get("serviceaccount") or {}
    return {
        "kind": kind,
        "namespace": who.get("namespace", "") if who.get("kind") == "service_account" else "",
        "serviceaccount": {"name": account.get("name") or who.get("name", ""), "uid": account.get("uid", "")},
        "pod": claims.get("pod"), "secret": claims.get("secret"), "node": claims.get("node"),
        "legacy_secret": claims.get("legacy_secret", ""),
        "bootstrap_token_id": claims.get("bootstrap_token_id", ""),
        "ca_fingerprint": claims.get("ca_fingerprint", ""),
        "user": who.get("name", "") if who.get("kind") == "user" else "",
        "groups": who.get("groups", []) if who.get("kind") == "user" else [],
        "match_salt": finding.match_salt, "match_hash": finding.match_hash,
        "expires_at": finding.expires_at.isoformat() if finding.expires_at else None,
    }


# --- how to kill it ------------------------------------------------------------------

def kill_plan(finding):
    """The steps that kill this credential, and how KubeProof can confirm each one.

    confirm is public (KubeProof sees it from outside), agent (the owner's agent sees it),
    time (it dies on its own) or none (nothing can confirm it without using the key).
    """
    check = agent_check(finding) or {}
    kind, kind_secret = check.get("kind"), finding.secret_kind
    ns = check.get("namespace") or "<namespace>"
    steps = []
    expiry = f" or wait until it expires on {_when(finding.expires_at)}" if finding.expires_at else ""

    def step(text, confirm):
        steps.append({"do": text, "confirm": confirm})

    if finding.liveness in (DEAD, INVALID, NO_SECRET):
        step("Nothing to kill. Remove it from where it was published, including the git history.", "none")
        return steps
    if kind == "bound_pod":
        pod = (check.get("pod") or {}).get("name") or "<pod>"
        step(f"Delete the pod {ns}/{pod}. If a Deployment or StatefulSet runs it, a new pod starts with a new "
             "token, and the leaked one stops working within about 10 seconds (Kubernetes caches logins that long).", "agent")
    elif kind == "bound_secret":
        name = (check.get("secret") or {}).get("name") or "<secret>"
        step(f"Delete the Secret {ns}/{name} that the token is bound to. The token stops working within about 10 seconds.", "agent")
    elif kind == "bound_node":
        name = (check.get("node") or {}).get("name") or "<node>"
        step(f"Delete or replace the node {name} that the token is bound to.", "agent")
    elif kind == "legacy_secret":
        step(f"Delete the Secret {ns}/{check['legacy_secret']}. Kubernetes stops accepting the token within about 10 seconds. "
             "Check first that no pod still mounts it; the agent does this for you.", "agent")
        step("Move whatever used it to short-lived tokens (kubectl create token, or a projected volume).", "none")
    elif kind == "service_account":
        sa = check["serviceaccount"]["name"] or "<service account>"
        step(f"Delete and recreate the service account {ns}/{sa}: tokens made for the old one stop working, "
             f"because the new one has a new UID{expiry}.", "agent")
    elif kind == "bootstrap":
        step(f"Delete the Secret kube-system/bootstrap-token-{check['bootstrap_token_id']}.", "agent")
    elif kind_secret in ("client_cert",):
        user = (finding.identity or {}).get("name") or "<user>"
        if is_admin(finding.identity):
            step("Kubernetes cannot revoke a client certificate, and system:masters skips every permission check, "
                 "so removing bindings does not help.", "none")
        else:
            step(f"Kubernetes cannot revoke a client certificate. Take away its power now: delete the RoleBindings "
                 f"and ClusterRoleBindings for the user {user} and its groups.", "agent")
        step("Replace the cluster's CA (for kubeadm: kubernetes.io/docs/tasks/tls/manual-rotation-of-ca-certificates). "
             f"Every certificate from the old CA stops working{expiry}.", "public")
    elif kind_secret == "static_token":
        step("Remove the token from the API server's --token-auth-file and restart the API server.", "none")
    elif kind_secret == "eks_token":
        step("Nothing to do: it stops working 15 minutes after it was made. If the AWS role behind it leaked too, "
             "rotate that role's keys.", "time")
    elif kind_secret == "oidc_refresh_token":
        step("Revoke the refresh token at the identity provider that issued it.", "none")
    elif kind_secret == "basic_auth":
        step("Remove the password from the API server's basic-auth file (old clusters only) and restart it.", "none")
    if finding.secret_kind == "jwt" and finding.issuer and finding.signature == "verified":
        step("Or rotate the cluster's service account signing key: every token signed by the old key stops "
             "working. KubeProof sees the old key disappear from the issuer's public keys.", "public")
    step("Remove it from where it was published, including the git history.", "none")
    return steps
