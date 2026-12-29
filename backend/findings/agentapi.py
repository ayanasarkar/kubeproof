"""The API that kubeproof-agent talks to, from inside a registered cluster.

Every request after enrollment is signed with the agent's Ed25519 key:

    X-KubeProof-Agent:     the agent's key ID
    X-KubeProof-Timestamp: unix seconds (must be within 5 minutes of the server's clock)
    X-KubeProof-Nonce:     random hex, never reused (replays are refused)
    X-KubeProof-Signature: base64 Ed25519 signature of
        "KUBEPROOF-AGENT-V1\\n" METHOD "\\n" PATH "\\n" TIMESTAMP "\\n" NONCE "\\n" hex(SHA-256(body))

What the agent observed comes back as a DSSE envelope signed with the same key, so the
observation itself can be checked later by anyone, not only this request.

The agent only ever learns what it needs for one check (names, UIDs, a salted hash),
never the leaked credential, and a check ID it cannot forge ties each answer to the
question KubeProof asked.
"""
import hashlib
import hmac
import json
import re
import time
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.decorators import api_view, throttle_classes
from rest_framework.response import Response

from . import ledger, lifecycle, liveness
from .models import Agent, AgentEnrollment, Attestation, Finding
from .parser import label
from .signing import (ATTESTATION_TYPE, SignatureError, b64, key_id, open_envelope, public_key_from_b64,
                      server_public, unb64)
from .throttles import AgentThrottle, EnrollThrottle

CLOCK_SKEW = 300
NONCE = re.compile(r"[0-9a-f]{16,64}")
CHECK_LIFETIME = 3600
VERDICTS = {"dead", "alive", "defanged", "unknown"}
ACTIONS = {"none", "killed", "kill_refused"}
MAX_BODY = 64 * 1024
MAX_CHECKS = 50


class AgentAuthError(Exception):
    pass


def _deny(message, status=401):
    return Response({"error": message}, status=status)


def message_to_sign(method, path, timestamp, nonce, body):
    return "\n".join(["KUBEPROOF-AGENT-V1", method, path, timestamp, nonce,
                      hashlib.sha256(body).hexdigest()]).encode()


def authenticate(request):
    meta = request.META
    agent_id = meta.get("HTTP_X_KUBEPROOF_AGENT", "")
    timestamp = meta.get("HTTP_X_KUBEPROOF_TIMESTAMP", "")
    nonce = meta.get("HTTP_X_KUBEPROOF_NONCE", "")
    signature = meta.get("HTTP_X_KUBEPROOF_SIGNATURE", "")
    if not (agent_id and timestamp and nonce and signature):
        raise AgentAuthError("This endpoint is for kubeproof-agent: the request is not signed.")
    agent = Agent.objects.select_related("cluster__workspace").filter(
        key_id=agent_id[:32], revoked_at__isnull=True).first()
    if agent is None:
        raise AgentAuthError("This agent is not enrolled, or it was removed.")
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > CLOCK_SKEW:
        raise AgentAuthError("The request's time is too far from the server's. Check the clock.")
    if not NONCE.fullmatch(nonce):
        raise AgentAuthError("The request's nonce is not valid.")
    body = request.body
    if len(body) > MAX_BODY:
        raise AgentAuthError("The request is too large.")
    try:
        public_key_from_b64(agent.public_key).verify(
            unb64(signature, "signature"),
            message_to_sign(request.method, request.get_full_path(), timestamp, nonce, body))
    except (InvalidSignature, SignatureError):
        raise AgentAuthError("The request's signature does not match this agent's key.") from None
    if not cache.add(f"agent-nonce:{agent.key_id}:{nonce}", 1, CLOCK_SKEW * 2):
        raise AgentAuthError("This request was already received once.")
    now = timezone.now()
    if agent.last_seen_at is None or (now - agent.last_seen_at).total_seconds() > 30:
        Agent.objects.filter(pk=agent.pk).update(last_seen_at=now)
    return agent, body


# --- check IDs ----------------------------------------------------------------------

def _check_key():
    return hmac.new(settings.SECRET_KEY.encode(), b"kubeproof-check-v1", hashlib.sha256).digest()


def check_id(agent, finding_id, kind, issued=None):
    issued = int(issued if issued is not None else time.time())
    mac = hmac.new(_check_key(), f"{agent.key_id}|{finding_id}|{kind}|{issued}".encode(), hashlib.sha256)
    return f"{issued}.{mac.hexdigest()[:40]}"


def valid_check_id(agent, finding_id, kind, value):
    issued, _, _ = str(value).partition(".")
    if not issued.isdigit() or time.time() - int(issued) > CHECK_LIFETIME:
        return False
    return hmac.compare_digest(check_id(agent, finding_id, kind, int(issued)), str(value))


# --- which findings an agent may check -------------------------------------------------

def in_scope(cluster):
    """Findings from this cluster in its owner's workspace, plus findings disclosed to it."""
    mine = Q(workspace=cluster.workspace) | Q(disclosures__cluster=cluster)
    if cluster.issuer:
        source = Q(issuer=cluster.issuer) & ~Q(signature="failed")
    else:
        source = Q(claims__ca_fingerprint=cluster.ca_fingerprint)
    return Finding.objects.filter(mine & source).distinct()


APPROVAL_SECONDS = 3600  # an approved kill must happen within the hour, or be approved again


def kill_allowed_for(cluster, agent, finding, at=None):
    """The owner's policy, the agent's -allow-kill, and for "approve", a person's fresh yes for this finding."""
    if not agent.can_kill:
        return False
    if cluster.kill_policy == cluster.KillPolicy.KILL_SAFE:
        return True
    if cluster.kill_policy == cluster.KillPolicy.APPROVE and finding.kill_approved_at is not None:
        return ((at or timezone.now()) - finding.kill_approved_at).total_seconds() < APPROVAL_SECONDS
    return False


def work_for(agent):
    cluster, items = agent.cluster, []
    recently = timezone.now() - timedelta(seconds=settings.AGENT_RECHECK_SECONDS)
    for finding in in_scope(cluster).filter(liveness__in=liveness.OPEN).order_by("-created_at")[:200]:
        check = liveness.agent_check(finding)
        if check is None:
            continue
        last = Attestation.objects.filter(agent=agent, finding=finding).order_by("-created_at").first()
        asked = finding.agent_requested_at is not None and (last is None or finding.agent_requested_at > last.created_at)
        pending = liveness.owner_pending(finding)
        confirm = pending is not None and liveness.owner_confirmed(pending, timezone.now())
        if last is not None and last.created_at > recently and not asked and not confirm:
            continue
        items.append({"check_id": check_id(agent, finding.id, check["kind"]), "finding_id": finding.id,
                      "fingerprint": finding.fingerprint, "kill_allowed": kill_allowed_for(cluster, agent, finding), **check})
        if len(items) >= MAX_CHECKS:
            break
    return items


# --- views -----------------------------------------------------------------------------

def _json(body):
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


@api_view(["POST"])
@throttle_classes([EnrollThrottle])
def enroll(request):
    """A new agent trades a one-time code (from the Register page) for a place in the cluster."""
    data = request.data if isinstance(request.data, dict) else {}
    code = data.get("code") if isinstance(data.get("code"), str) else ""
    try:
        public_key = public_key_from_b64(data.get("public_key"))
    except SignatureError as error:
        return _deny(str(error), 400)
    raw = unb64(data["public_key"])
    with transaction.atomic():
        enrollment = AgentEnrollment.objects.select_for_update().select_related("cluster__workspace").filter(
            code_hash=hashlib.sha256(code.encode()).hexdigest(), used_at__isnull=True,
            created_at__gte=timezone.now() - timedelta(hours=1)).first()
        if enrollment is None:
            return _deny("This code has expired or was already used. Make a new one on the Register page.", 400)
        if Agent.objects.filter(key_id=key_id(raw)).exists():
            return _deny("This key is already enrolled. Each agent needs its own key.", 400)
        cluster = enrollment.cluster
        agent = Agent.objects.create(
            cluster=cluster, name=label(data.get("name")).strip()[:80] or "kubeproof-agent",
            key_id=key_id(raw), public_key=b64(raw), version=label(data.get("version"))[:32],
            can_kill=data.get("can_kill") is True)
        enrollment.used_at = timezone.now()
        enrollment.save(update_fields=["used_at"])
        ledger.append(cluster.workspace, "agent.enrolled", {
            "cluster": cluster.id, "agent": agent.key_id, "name": agent.name, "can_kill": agent.can_kill,
            "at": enrollment.used_at.isoformat()})
    del public_key
    return Response({"agent_id": agent.key_id, "poll_seconds": settings.AGENT_POLL_SECONDS,
                     "cluster": {"id": cluster.id, "owner_name": cluster.owner_name, "issuer": cluster.issuer,
                                 "ca_fingerprint": cluster.ca_fingerprint, "kill_policy": cluster.kill_policy},
                     "server_key": server_public()}, status=201)


@api_view(["GET"])
@throttle_classes([AgentThrottle])
def work(request):
    try:
        agent, _ = authenticate(request)
    except AgentAuthError as error:
        return _deny(str(error))
    return Response({"checks": work_for(agent), "poll_seconds": settings.AGENT_POLL_SECONDS,
                     "kill_policy": agent.cluster.kill_policy})


def _clean_permissions(value):
    if not isinstance(value, dict):
        return None
    checks = []
    for item in value.get("checks", [])[:20] if isinstance(value.get("checks"), list) else []:
        if isinstance(item, dict):
            checks.append({"what": label(item.get("what"))[:120], "allowed": item.get("allowed") is True})
    return {"tier": label(value.get("tier"))[:16], "summary": label(value.get("summary"))[:300], "checks": checks}


def _clean_impact(value):
    if not isinstance(value, dict):
        return {}
    pods = value.get("pods") if isinstance(value.get("pods"), list) else []
    return {"pods": [label(p)[:253] for p in pods[:20]], "safe": value.get("safe") is True,
            "why": label(value.get("why"))[:300]}


@api_view(["POST"])
@throttle_classes([AgentThrottle])
def report(request):
    try:
        agent, body = authenticate(request)
    except AgentAuthError as error:
        return _deny(str(error))
    data = _json(body)
    if data is None:
        return _deny("Send {\"envelope\": <DSSE envelope>}.", 400)
    try:
        payload = open_envelope(data.get("envelope"), public_key_from_b64(agent.public_key), ATTESTATION_TYPE)
    except SignatureError as error:
        return _deny(str(error), 400)
    finding_id, kind = payload.get("finding_id"), payload.get("kind")
    verdict, action = payload.get("verdict"), payload.get("action", "none")
    if payload.get("v") != 1 or not isinstance(finding_id, int) or verdict not in VERDICTS or action not in ACTIONS:
        return _deny("The attestation is not in the format this server understands (v1).", 400)
    if not valid_check_id(agent, finding_id, kind, payload.get("check_id", "")):
        return _deny("This check was not asked for, or it is more than an hour old.", 400)
    finding = in_scope(agent.cluster).filter(pk=finding_id).first()
    if finding is None:
        return _deny("This finding is not one this agent may check.", 404)
    try:
        observed_at = datetime.fromisoformat(str(payload.get("at", "")).replace("Z", "+00:00"))
    except ValueError:
        return _deny("The attestation has no valid time.", 400)
    if abs((timezone.now() - observed_at).total_seconds()) > CHECK_LIFETIME:
        return _deny("The attestation's time is too far from now.", 400)
    reason = label(payload.get("reason")).strip()[:500] or "The agent gave no reason."
    return Response(apply(finding, agent, kind, verdict, action, reason, payload, data["envelope"]))


@transaction.atomic
def apply(finding, agent, kind, verdict, action, reason, payload, envelope):
    Attestation.objects.create(finding=finding, agent=agent, kind=kind, verdict=verdict, action=action,
                               envelope=envelope, payload=payload)
    if (permissions := _clean_permissions(payload.get("permissions"))) is not None:
        finding.permissions = permissions
        finding.save(update_fields=["permissions"])
    who = f"Checked inside the cluster by the agent {agent.name} (key {agent.key_id[:12]}), which signed what it saw."
    impact = _clean_impact(payload.get("impact"))
    if action == "kill_refused":
        pods = ", ".join(impact.get("pods", []))
        detail = (f"The agent did not kill it: {pods} still depends on it. " if pods else "The agent did not kill it. ")
        lifecycle.record(finding, "kill_refused", detail + impact.get("why", ""), agent=agent.key_id)
    expired = finding.expires_at is not None and finding.expires_at <= liveness.now()
    evidence_store = finding.liveness_evidence if isinstance(finding.liveness_evidence, dict) else {}
    pending = liveness.owner_pending(finding)
    agent_info = {"key_id": agent.key_id, "name": agent.name, "public_key": agent.public_key}
    if verdict == "unknown" or expired:
        lifecycle.record(finding, "agent_checked", f"{reason} {who}", agent=agent.key_id, verdict=verdict)
    elif verdict == "dead" and finding.liveness != liveness.DEAD and settings.OWNER_DEAD_CONFIRM_SECONDS > 0 and not (
            pending and liveness.owner_confirmed(pending, liveness.now())):
        # First sighting (or too soon after it): Kubernetes may still accept the token from its login cache.
        if pending is None:
            evidence_store["owner_dead"] = {"first_seen": liveness.now().isoformat(), "agent": agent.key_id,
                                            "action": action, "attestation": envelope}
            finding.liveness_evidence = evidence_store
            finding.save(update_fields=["liveness_evidence"])
            lifecycle.record(finding, "killed" if action == "killed" else "agent_checked",
                             f"{reason} {who} {liveness.pending_note(finding)}", agent=agent.key_id, verdict=verdict)
        else:
            lifecycle.record(finding, "agent_checked", f"{reason} {who} Too soon to confirm; it will be checked again.",
                             agent=agent.key_id, verdict=verdict)
    else:
        state = {"dead": liveness.DEAD, "defanged": liveness.DEFANGED}.get(verdict) or (
            liveness.LIVE_UNREVOCABLE if liveness.is_admin(finding.identity) and kind == "client_cert" else liveness.LIVE)
        reasons = [reason, who]
        evidence = {"kind": "agent", "agent": agent_info, "attestation": envelope}
        first = evidence_store.pop("owner_dead", None)
        if state == liveness.DEAD and first:
            seconds = int((liveness.now() - datetime.fromisoformat(first["first_seen"])).total_seconds())
            reasons.append(f"Confirmed by a second check {seconds} seconds after the first, once Kubernetes' "
                           f"{liveness.TOKEN_CACHE_SECONDS}-second login cache had expired.")
            evidence["first_attestation"] = first.get("attestation")
        finding.liveness_evidence = evidence_store
        killed = action == "killed" or (state == liveness.DEAD and (first or {}).get("action") == "killed")
        changed = lifecycle.transition(finding, state, "owner", reasons,
                                       kind="killed" if killed and not first else "agent_report", evidence=evidence)
        if not changed:
            finding.save(update_fields=["liveness_evidence"])
            lifecycle.record(finding, "agent_checked", f"{reason} {who}", agent=agent.key_id, verdict=verdict)
    finding.refresh_from_db()
    certificate = getattr(finding, "certificate", None)
    return {"liveness": finding.liveness, "pending": liveness.pending_note(finding) or None,
            "certificate": certificate.public_id if certificate and not certificate.revoked_at else None}
