import base64
import json
import statistics

from django.db.models import Count, Q
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.response import Response

from . import agentapi, ledger, lifecycle, liveness, registry, report, samples
from .analyze import analyze
from .auth import CanSubmit, SignedIn, context_of, new_api_key
from .models import Agent, ApiKey, DeathCertificate, Disclosure, Finding, RegisteredCluster
from .parser import ParseError, label
from .serializers import (AgentSerializer, ApiKeySerializer, FindingDetailSerializer, FindingSerializer,
                          RegisteredClusterSerializer, ResolutionSerializer)
from .signing import CERTIFICATE_TYPE, server_public
from .throttles import (AnalyzeThrottle, DiscloseThrottle, KeysThrottle, RecheckThrottle, RegistryThrottle)

LIST_LIMIT = 200


def _body(request):
    return request.data if isinstance(request.data, dict) else {}


def visible(context):
    """What a workspace may see: its own findings, and findings disclosed to its clusters."""
    return Finding.objects.filter(
        Q(workspace=context.workspace) | Q(disclosures__cluster__workspace=context.workspace)).distinct()


def _find(request, pk):
    return get_object_or_404(visible(context_of(request)).select_related("workspace"), pk=pk)


def _detail(request, finding):
    return FindingDetailSerializer(finding, context={"workspace": context_of(request).workspace}).data


@api_view(["POST"])
@permission_classes([CanSubmit])
@throttle_classes([AnalyzeThrottle])
def analyze_view(request):
    """The website, and the scanner with a workspace API key, send credentials here.
    With sign-in off (a laptop), it is open, so the scanner on the same computer just works."""
    data = _body(request)
    credential, sample, source = data.get("credential"), data.get("server_cert"), data.get("source")
    if not isinstance(credential, str) or not all(v is None or isinstance(v, str) for v in (sample, source)):
        return Response({"error": "Send a text field named 'credential'."}, status=400)
    try:
        finding = analyze(credential, sample, source, workspace=context_of(request).workspace)
    except ParseError as error:
        return Response({"error": str(error)}, status=400)
    return Response(_detail(request, finding), status=201)


@api_view(["GET"])
@permission_classes([SignedIn])
def finding_list(request):
    context = context_of(request)
    findings = visible(context).order_by("-created_at", "-id")[:LIST_LIMIT]
    return Response(FindingSerializer(findings, many=True, context={"workspace": context.workspace}).data)


@api_view(["GET", "PATCH"])
@permission_classes([SignedIn])
def finding_detail(request, pk):
    finding = _find(request, pk)
    if request.method == "PATCH":
        data = ResolutionSerializer(data=request.data)
        if not data.is_valid():
            return Response({"error": "resolution must be open, reported or rotated."}, status=400)
        finding.resolution = data.validated_data["resolution"]
        finding.save(update_fields=["resolution"])
        lifecycle.record(finding, "resolution", f"Marked {finding.resolution} by a person.",
                         account=context_of(request).account)
    return Response(_detail(request, finding))


@api_view(["GET"])
@permission_classes([SignedIn])
def finding_report(request, pk):
    finding = _find(request, pk)
    return Response({"text": report.build(finding, request.build_absolute_uri("/"))})


@api_view(["POST"])
@permission_classes([SignedIn])
@throttle_classes([RecheckThrottle])
def finding_recheck(request, pk):
    """Check the public signs again now, and ask the owner's agent to look at it on its next poll."""
    finding = _find(request, pk)
    finding.agent_requested_at = timezone.now()
    change = liveness.recheck_public(finding)
    finding.save(update_fields=["agent_requested_at", "liveness_evidence"])
    if change:
        state, source, reasons, evidence = change
        lifecycle.transition(finding, state, source, reasons, kind="rechecked", evidence=evidence)
    else:
        note = liveness.pending_note(finding) or (finding.liveness_evidence or {}).get("last_error") or \
            "Public signs checked: nothing has changed."
        lifecycle.record(finding, "rechecked", note)
    finding.refresh_from_db()
    return Response(_detail(request, finding))


@api_view(["POST"])
@permission_classes([SignedIn])
@throttle_classes([RecheckThrottle])
def finding_approve_kill(request, pk):
    """The cluster's owner lets their agent kill this one credential, once, within the hour."""
    context = context_of(request)
    finding = _find(request, pk)
    clusters = [c for c in RegisteredCluster.objects.filter(workspace=context.workspace,
                                                            kill_policy=RegisteredCluster.KillPolicy.APPROVE)
                if agentapi.in_scope(c).filter(pk=finding.pk).exists()]
    if not clusters:
        return Response({"error": "Only the owner of this credential's cluster can approve a kill, and only when "
                                  "the cluster's kill policy is \"Ask me before each kill\"."}, status=403)
    if finding.liveness not in liveness.OPEN or liveness.agent_check(finding) is None:
        return Response({"error": "There is nothing for the agent to kill here."}, status=400)
    at = timezone.now()
    finding.kill_approved_at, finding.kill_approved_by, finding.agent_requested_at = at, context.account or "local", at
    finding.save(update_fields=["kill_approved_at", "kill_approved_by", "agent_requested_at"])
    lifecycle.record(finding, "kill_approved", f"Kill approved by {finding.kill_approved_by}. The agent may kill it "
                                               f"on its next check, within the hour, if nothing depends on it.",
                     by=finding.kill_approved_by, clusters=[c.id for c in clusters])
    finding.refresh_from_db()
    return Response(_detail(request, finding))


@api_view(["POST"])
@permission_classes([SignedIn])
@throttle_classes([DiscloseThrottle])
def finding_disclose(request, pk):
    """Send a finding to the registered owner of its cluster. Their agent then checks it,
    and the finder sees the outcome, all without either side using the credential."""
    context = context_of(request)
    finding = get_object_or_404(Finding.objects.select_related("workspace"), pk=pk, workspace=context.workspace)
    cluster_id = _body(request).get("cluster_id")
    cluster = next((c for c in registry.clusters_for(finding) if c.id == cluster_id), None)
    if cluster is None:
        return Response({"error": "That registered owner does not match this finding's cluster."}, status=400)
    if cluster.workspace_id == context.workspace.id:
        return Response({"error": "This cluster is registered in your own workspace already."}, status=400)
    _, created = Disclosure.objects.get_or_create(finding=finding, cluster=cluster,
                                                  defaults={"created_by": context.account})
    if created:
        if finding.resolution == Finding.Resolution.OPEN:
            finding.resolution = Finding.Resolution.REPORTED
            finding.save(update_fields=["resolution"])
        lifecycle.record(finding, "disclosed", f"Sent to {cluster.owner_name}, the cluster's registered owner. "
                                               "Their agent will check it.", cluster=cluster.id)
        ledger.append(cluster.workspace, "disclosure.received", {
            "finding": finding.id, "fingerprint": finding.fingerprint, "cluster": cluster.id,
            "at": timezone.now().isoformat()})
    return Response(_detail(request, finding), status=201 if created else 200)


@api_view(["GET"])
@permission_classes([SignedIn])
def metrics(request):
    """The numbers for the dashboard: how many leaks are still alive, and how fast they die."""
    findings = visible(context_of(request))
    counts = dict(findings.values_list("liveness").annotate(n=Count("id")).values_list("liveness", "n"))
    lifetimes = [(f.dead_at - f.created_at).total_seconds()
                 for f in findings.filter(liveness=liveness.DEAD, dead_at__isnull=False).exclude(liveness_source="time")
                 .only("dead_at", "created_at")[:1000] if f.dead_at > f.created_at]
    return Response({
        "total": sum(counts.values()), "by_liveness": counts,
        "alive": sum(counts.get(s, 0) for s in (liveness.LIVE, liveness.LIVE_UNREVOCABLE,
                                                liveness.POSSIBLY_LIVE, liveness.DEFANGED)),
        "killed": len(lifetimes),
        "median_time_to_dead_seconds": int(statistics.median(lifetimes)) if lifetimes else None,
    })


@api_view(["GET"])
@permission_classes([SignedIn])
def ledger_verify(request):
    """Recompute this workspace's hash chain and say whether any entry was changed."""
    return Response(ledger.verify(context_of(request).workspace))


@api_view(["GET"])
def certificate_view(request, public_id):
    """Public on purpose: a death certificate is meant to be passed around and checked."""
    certificate = get_object_or_404(DeathCertificate, public_id=public_id[:32])
    envelope = certificate.envelope
    statement = json.loads(base64.b64decode(envelope["payload"]))
    return Response({
        "public_id": certificate.public_id, "statement": statement, "envelope": envelope,
        "payload_type": CERTIFICATE_TYPE, "server_key": server_public(),
        "revoked_at": certificate.revoked_at, "revoked_reason": certificate.revoked_reason,
        "how_to_verify": "Decode payload (base64), then check signatures[0].sig with the Ed25519 public key in "
                         "server_key over PAE(payloadType, payload), as the DSSE spec defines. "
                         "kubeproof-agent verify <file> does this for you.",
    })


@api_view(["GET"])
def server_keys(request):
    return Response({"keys": [server_public()]})


@api_view(["GET"])
def health(request):
    """For the host's health check."""
    return Response({"ok": True})


@api_view(["GET"])
def sample_list(request):
    return Response(samples.load())


# --- workspace and scanner keys -------------------------------------------------------

@api_view(["GET"])
@permission_classes([SignedIn])
def workspace_view(request):
    context = context_of(request)
    return Response({"id": context.workspace.id, "name": context.workspace.name, "role": context.role,
                     "via": context.via})


@api_view(["GET", "POST"])
@permission_classes([SignedIn])
@throttle_classes([KeysThrottle])
def api_keys(request):
    context = context_of(request)
    if request.method == "POST":
        name = label(_body(request).get("name")).strip()[:80] or "scanner"
        entry, key = new_api_key(context.workspace, name, context.account)
        ledger.append(context.workspace, "api_key.created", {"prefix": entry.prefix, "name": name,
                                                             "by": context.account, "at": entry.created_at.isoformat()})
        return Response({**ApiKeySerializer(entry).data, "key": key}, status=201)
    keys = ApiKey.objects.filter(workspace=context.workspace, revoked_at__isnull=True)[:LIST_LIMIT]
    return Response(ApiKeySerializer(keys, many=True).data)


@api_view(["DELETE"])
@permission_classes([SignedIn])
def api_key_detail(request, pk):
    context = context_of(request)
    entry = get_object_or_404(ApiKey, pk=pk, workspace=context.workspace, revoked_at__isnull=True)
    entry.revoked_at = timezone.now()
    entry.save(update_fields=["revoked_at"])
    ledger.append(context.workspace, "api_key.revoked", {"prefix": entry.prefix, "by": context.account,
                                                         "at": entry.revoked_at.isoformat()})
    return Response(status=204)


# --- registry and agents ----------------------------------------------------------------

@api_view(["POST"])
@permission_classes([SignedIn])
@throttle_classes([RegistryThrottle])
def registry_challenge(request):
    return Response(registry.new_challenge(context_of(request).account), status=201)


@api_view(["GET", "POST"])
@permission_classes([SignedIn])
@throttle_classes([RegistryThrottle])
def registry_list(request):
    context = context_of(request)
    if request.method == "POST":
        try:
            entry = registry.register(context, _body(request))
        except registry.RegistryError as error:
            return Response({"error": str(error)}, status=400)
        ledger.append(context.workspace, "cluster.registered", {
            "cluster": entry.id, "method": entry.method, "issuer": entry.issuer,
            "ca_fingerprint": entry.ca_fingerprint, "by": context.account, "at": timezone.now().isoformat()})
        return Response(RegisteredClusterSerializer(entry).data, status=201)
    entries = RegisteredCluster.objects.filter(workspace=context.workspace)[:LIST_LIMIT]
    return Response(RegisteredClusterSerializer(entries, many=True).data)


def _cluster(request, pk):
    return get_object_or_404(RegisteredCluster, pk=pk, workspace=context_of(request).workspace)


@api_view(["PATCH", "DELETE"])
@permission_classes([SignedIn])
def registry_detail(request, pk):
    context, cluster = context_of(request), _cluster(request, pk)
    if request.method == "DELETE":
        cluster.delete()
        ledger.append(context.workspace, "cluster.removed", {"cluster": pk, "by": context.account,
                                                             "at": timezone.now().isoformat()})
        return Response(status=204)
    policy = _body(request).get("kill_policy")
    if policy not in RegisteredCluster.KillPolicy.values:
        return Response({"error": "kill_policy must be report, approve or kill_safe."}, status=400)
    cluster.kill_policy = policy
    cluster.save(update_fields=["kill_policy"])
    ledger.append(context.workspace, "cluster.kill_policy", {"cluster": pk, "kill_policy": policy,
                                                             "by": context.account, "at": timezone.now().isoformat()})
    return Response(RegisteredClusterSerializer(cluster).data)


@api_view(["POST"])
@permission_classes([SignedIn])
@throttle_classes([RegistryThrottle])
def agent_enrollment(request, pk):
    cluster = _cluster(request, pk)
    code, expires_at = registry.new_enrollment(cluster)
    server = request.build_absolute_uri("/").rstrip("/")
    return Response({"code": code, "expires_at": expires_at, "server": server,
                     "command": f"kubeproof-agent enroll -server {server} -code {code}"}, status=201)


@api_view(["DELETE"])
@permission_classes([SignedIn])
def agent_detail(request, pk, agent_pk):
    context, cluster = context_of(request), _cluster(request, pk)
    agent = get_object_or_404(Agent, pk=agent_pk, cluster=cluster, revoked_at__isnull=True)
    agent.revoked_at = timezone.now()
    agent.save(update_fields=["revoked_at"])
    ledger.append(context.workspace, "agent.removed", {"cluster": pk, "agent": agent.key_id,
                                                       "by": context.account, "at": agent.revoked_at.isoformat()})
    return Response(AgentSerializer(agent).data)
