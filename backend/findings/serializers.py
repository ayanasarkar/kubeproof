from django.utils import timezone
from rest_framework import serializers

from . import liveness, registry
from .models import Agent, ApiKey, Finding, FindingEvent, RegisteredCluster

FINDING_FIELDS = [
    "id", "type", "secret_kind", "fingerprint", "fingerprint_kind", "issuer", "server", "cluster",
    "expires_at", "signature", "ca_match", "status", "owners", "identity", "claims", "risk",
    "risk_reasons", "limits", "proof", "sources", "resolution", "times_seen", "created_at", "last_seen_at",
    "liveness", "liveness_source", "liveness_reasons", "liveness_checked_at", "dead_at", "permissions",
]


class EventSerializer(serializers.ModelSerializer):
    class Meta:
        model = FindingEvent
        fields = ["kind", "liveness_from", "liveness_to", "detail", "ledger_hash", "created_at"]


class FindingSerializer(serializers.ModelSerializer):
    """A finding as its own workspace sees it. Pass context={"workspace": ...} for the finder/owner view."""

    time_to_dead_seconds = serializers.SerializerMethodField()
    pending = serializers.SerializerMethodField()
    access = serializers.SerializerMethodField()

    class Meta:
        model = Finding
        fields = FINDING_FIELDS + ["time_to_dead_seconds", "pending", "access"]

    def get_time_to_dead_seconds(self, f):
        return int((f.dead_at - f.created_at).total_seconds()) if f.dead_at else None

    def get_pending(self, f):
        return liveness.pending_note(f) or None

    def get_access(self, f):
        workspace = self.context.get("workspace")
        return "finder" if workspace is None or f.workspace_id == workspace.id else "owner"


class FindingDetailSerializer(FindingSerializer):
    events = EventSerializer(many=True, read_only=True)
    kill_plan = serializers.SerializerMethodField()
    certificate = serializers.SerializerMethodField()
    disclosure_targets = serializers.SerializerMethodField()
    disclosed_to = serializers.SerializerMethodField()
    agent_check = serializers.SerializerMethodField()
    kill_approval = serializers.SerializerMethodField()

    class Meta(FindingSerializer.Meta):
        fields = FindingSerializer.Meta.fields + [
            "events", "kill_plan", "certificate", "disclosure_targets", "disclosed_to", "agent_check", "kill_approval"]

    def get_kill_plan(self, f):
        return liveness.kill_plan(f)

    def get_kill_approval(self, f):
        """For the cluster's owner when their policy asks before each kill: can they approve it now?"""
        from .agentapi import APPROVAL_SECONDS, in_scope
        workspace = self.context.get("workspace")
        check = liveness.agent_check(f)
        if workspace is None or check is None or check["kind"] not in ("bound_pod", "bound_secret", "legacy_secret", "bootstrap"):
            return None
        asks = [c for c in RegisteredCluster.objects.filter(workspace=workspace, kill_policy=RegisteredCluster.KillPolicy.APPROVE)
                if in_scope(c).filter(pk=f.pk).exists()]
        if not asks:
            return None
        fresh = f.kill_approved_at is not None and (timezone.now() - f.kill_approved_at).total_seconds() < APPROVAL_SECONDS
        return {"can_approve": f.liveness in liveness.OPEN, "approved_at": f.kill_approved_at if fresh else None,
                "approved_by": f.kill_approved_by if fresh else ""}

    def get_agent_check(self, f):
        check = liveness.agent_check(f)
        return check["kind"] if check else None

    def get_certificate(self, f):
        certificate = getattr(f, "certificate", None)
        if certificate is None:
            return None
        return {"public_id": certificate.public_id, "created_at": certificate.created_at,
                "revoked_at": certificate.revoked_at, "revoked_reason": certificate.revoked_reason}

    def get_disclosure_targets(self, f):
        """Registered owners of this finding's cluster in other workspaces, that it can be sent to."""
        workspace = self.context.get("workspace")
        if workspace is None or f.workspace_id != workspace.id:
            return []
        sent = set(f.disclosures.values_list("cluster_id", flat=True))
        return [{"cluster_id": c.id, "owner_name": c.owner_name, "proven": registry.proven_match(c, f),
                 "sent": c.id in sent}
                for c in registry.clusters_for(f) if c.workspace_id != workspace.id]

    def get_disclosed_to(self, f):
        return [{"owner_name": d.cluster.owner_name, "at": d.created_at}
                for d in f.disclosures.select_related("cluster")]


class ResolutionSerializer(serializers.Serializer):
    resolution = serializers.ChoiceField(choices=Finding.Resolution.choices)


class AgentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Agent
        fields = ["id", "name", "key_id", "version", "can_kill", "created_at", "last_seen_at", "revoked_at"]


class RegisteredClusterSerializer(serializers.ModelSerializer):
    agents = serializers.SerializerMethodField()

    class Meta:
        model = RegisteredCluster
        fields = ["id", "owner_name", "contact", "method", "issuer", "ca_fingerprint", "kill_policy",
                  "created_at", "agents"]

    def get_agents(self, cluster):
        return AgentSerializer(cluster.agents.filter(revoked_at__isnull=True), many=True).data


class ApiKeySerializer(serializers.ModelSerializer):
    class Meta:
        model = ApiKey
        fields = ["id", "name", "prefix", "created_by", "created_at", "last_used_at", "revoked_at"]
