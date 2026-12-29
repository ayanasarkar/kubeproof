"""KubeProof's data. The credential itself is never a field anywhere here.

A Workspace is one team. Everything a team sees (findings, registered clusters,
agents, scanner keys, its ledger) belongs to exactly one workspace. A finding is
shared with another workspace only through a Disclosure: a finder sending a leak
to the cluster's registered owner.
"""
from django.db import models


class Workspace(models.Model):
    name = models.CharField(max_length=120)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class Membership(models.Model):
    """A signed-in SSOJet user in a workspace. account is the user's SSOJet subject."""

    class Role(models.TextChoices):
        OWNER = "owner"
        MEMBER = "member"

    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="members")
    account = models.CharField(max_length=255, db_index=True)
    role = models.CharField(max_length=8, choices=Role.choices, default=Role.OWNER)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["workspace", "account"], name="one_membership_per_account")]


class ApiKey(models.Model):
    """A key the scanner uses to send findings to a workspace. Only its SHA-256 is kept."""

    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="api_keys")
    name = models.CharField(max_length=80)
    prefix = models.CharField(max_length=16)  # shown in lists, so people can tell keys apart
    key_hash = models.CharField(max_length=64, unique=True)
    created_by = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class Finding(models.Model):
    """Latest result for one credential in one workspace."""

    class Resolution(models.TextChoices):
        OPEN = "open"
        REPORTED = "reported"
        ROTATED = "rotated"

    class Liveness(models.TextChoices):
        DEAD = "dead"                          # proven to no longer work
        DEFANGED = "defanged"                  # still logs in, but can do nothing (owner's cluster says so)
        LIVE = "live"                          # the owner's own cluster says it would still be accepted
        LIVE_UNREVOCABLE = "live_unrevocable"  # an admin client certificate whose CA is still trusted
        POSSIBLY_LIVE = "possibly_live"        # proven real and unexpired; nobody has confirmed more
        UNKNOWN = "unknown"
        INVALID = "invalid"                    # never worked: the signature does not match
        NO_SECRET = "no_secret"                # nothing usable inside (a CLI kubeconfig, a cert without its key)

    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="findings")
    type = models.CharField(max_length=16)
    secret_kind = models.CharField(max_length=24, default="", blank=True)
    fingerprint = models.CharField(max_length=64, db_index=True)
    fingerprint_kind = models.CharField(max_length=8, default="sha256")  # sha256, or keyed for guessable secrets
    issuer = models.TextField(null=True, blank=True)
    server = models.TextField(null=True, blank=True)
    cluster = models.JSONField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    signature = models.CharField(max_length=16, default="not_checked")
    ca_match = models.CharField(max_length=16, default="not_checked")
    status = models.CharField(max_length=16, default="unknown")
    owners = models.JSONField(default=list, blank=True)
    identity = models.JSONField(null=True, blank=True)
    claims = models.JSONField(null=True, blank=True)  # what the credential is bound to: UIDs, names. Not secret.
    risk = models.CharField(max_length=8, default="medium")
    risk_reasons = models.JSONField(default=list, blank=True)
    limits = models.JSONField(default=list, blank=True)  # what could not be checked, and why
    proof = models.JSONField(null=True, blank=True)  # how to re-check the signature result
    sources = models.JSONField(default=list, blank=True)  # where it was found
    resolution = models.CharField(max_length=8, choices=Resolution.choices, default=Resolution.OPEN)
    times_seen = models.PositiveIntegerField(default=1)

    # The kill loop: is it still alive, and how do we know?
    liveness = models.CharField(max_length=16, choices=Liveness.choices, default=Liveness.UNKNOWN)
    liveness_source = models.CharField(max_length=8, default="", blank=True)  # public, owner or time
    liveness_reasons = models.JSONField(default=list, blank=True)
    liveness_evidence = models.JSONField(default=dict, blank=True)  # signals seen so far, for confirming death
    liveness_checked_at = models.DateTimeField(null=True, blank=True)
    dead_at = models.DateTimeField(null=True, blank=True)
    permissions = models.JSONField(null=True, blank=True)  # what it can do, from the owner's own cluster
    agent_requested_at = models.DateTimeField(null=True, blank=True)
    kill_approved_at = models.DateTimeField(null=True, blank=True)  # a person allowed the agent to kill it
    kill_approved_by = models.CharField(max_length=255, default="", blank=True)
    # For the owner's agent to recognise a stored legacy or bootstrap token: SHA-256 of salt + secret.
    match_salt = models.CharField(max_length=32, default="", blank=True)
    match_hash = models.CharField(max_length=64, default="", blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [models.UniqueConstraint(fields=["workspace", "fingerprint"], name="one_finding_per_secret")]


class FindingEvent(models.Model):
    """The timeline of a finding: found, checked, killed, proven dead."""

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="events")
    kind = models.CharField(max_length=24)
    liveness_from = models.CharField(max_length=16, default="", blank=True)
    liveness_to = models.CharField(max_length=16, default="", blank=True)
    detail = models.CharField(max_length=500, default="", blank=True)
    ledger_hash = models.CharField(max_length=64, default="", blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]


class LedgerEntry(models.Model):
    """An append-only, hash-chained log per workspace. Editing any entry breaks every hash after it."""

    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="ledger")
    seq = models.PositiveIntegerField()
    kind = models.CharField(max_length=32)
    body = models.JSONField()
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["seq"]
        constraints = [models.UniqueConstraint(fields=["workspace", "seq"], name="one_entry_per_seq")]


class DeathCertificate(models.Model):
    """A signed statement that a leaked credential no longer works, which anyone can verify."""

    public_id = models.CharField(max_length=32, unique=True)
    finding = models.OneToOneField(Finding, on_delete=models.CASCADE, related_name="certificate")
    envelope = models.JSONField()  # DSSE envelope signed by this server
    created_at = models.DateTimeField(auto_now_add=True)
    # Withdrawn when the owner's own cluster later shows the credential still works.
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_reason = models.CharField(max_length=300, default="", blank=True)


class RegisteredCluster(models.Model):
    """A cluster whose owner proved control of it, so leaks can be routed to them.

    account is the SSOJet user who registered it ("" when sign-in is off). The
    cluster belongs to that user's workspace: its agents check that workspace's
    findings, and findings other people disclose to it.
    """

    class Method(models.TextChoices):
        TOKEN = "token"  # a token from the cluster, made for a KubeProof code
        CERTIFICATE = "certificate"  # a certificate signed by the cluster's CA

    class KillPolicy(models.TextChoices):
        REPORT = "report"        # agents check and report, and never change the cluster
        KILL_SAFE = "kill_safe"  # agents may kill a leaked credential when nothing depends on it
        APPROVE = "approve"      # like kill_safe, but only a kill a person approved, within the hour

    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="clusters")
    account = models.CharField(max_length=255, default="", blank=True, db_index=True)
    owner_name = models.CharField(max_length=120)
    contact = models.CharField(max_length=254)
    method = models.CharField(max_length=12, choices=Method.choices)
    issuer = models.TextField(null=True, blank=True, db_index=True)
    ca_fingerprint = models.CharField(max_length=64, null=True, blank=True, db_index=True)
    kill_policy = models.CharField(max_length=12, choices=KillPolicy.choices, default=KillPolicy.REPORT)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class RegistrationChallenge(models.Model):
    """A one-time code the owner puts into their proof. It ties the proof to this request."""

    account = models.CharField(max_length=255, default="", blank=True)
    nonce = models.CharField(max_length=32, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)


class Agent(models.Model):
    """A kubeproof-agent running inside a registered cluster. It holds an Ed25519 key;
    KubeProof keeps only the public half and checks it on every request."""

    cluster = models.ForeignKey(RegisteredCluster, on_delete=models.CASCADE, related_name="agents")
    name = models.CharField(max_length=80)
    key_id = models.CharField(max_length=32, unique=True)
    public_key = models.CharField(max_length=64)  # base64 of the 32-byte Ed25519 public key
    version = models.CharField(max_length=32, default="", blank=True)
    can_kill = models.BooleanField(default=False)  # the agent was started with -allow-kill
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class AgentEnrollment(models.Model):
    """A one-time code an owner gives to a new agent. Only its SHA-256 is kept."""

    cluster = models.ForeignKey(RegisteredCluster, on_delete=models.CASCADE, related_name="enrollments")
    code_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    used_at = models.DateTimeField(null=True, blank=True)


class Attestation(models.Model):
    """What an agent observed about one finding, exactly as it signed it."""

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="attestations")
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="attestations")
    kind = models.CharField(max_length=24)
    verdict = models.CharField(max_length=16)
    action = models.CharField(max_length=16, default="none")
    envelope = models.JSONField()
    payload = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class Disclosure(models.Model):
    """A finder sent a finding to the registered owner of its cluster."""

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="disclosures")
    cluster = models.ForeignKey(RegisteredCluster, on_delete=models.CASCADE, related_name="disclosures")
    created_by = models.CharField(max_length=255, default="", blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["finding", "cluster"], name="one_disclosure_per_cluster")]
