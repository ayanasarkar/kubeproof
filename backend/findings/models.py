from django.db import models


class Finding(models.Model):
    """Latest result for one credential. The credential itself is never a field here."""

    class Resolution(models.TextChoices):
        OPEN = "open"
        REPORTED = "reported"
        ROTATED = "rotated"

    type = models.CharField(max_length=16)
    fingerprint = models.CharField(max_length=64, db_index=True)
    issuer = models.TextField(null=True, blank=True)
    server = models.TextField(null=True, blank=True)
    cluster = models.JSONField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    signature = models.CharField(max_length=16, default="not_checked")
    ca_match = models.CharField(max_length=16, default="not_checked")
    status = models.CharField(max_length=16, default="unknown")
    owners = models.JSONField(default=list, blank=True)
    identity = models.JSONField(null=True, blank=True)
    risk = models.CharField(max_length=8, default="medium")
    risk_reasons = models.JSONField(default=list, blank=True)
    limits = models.JSONField(default=list, blank=True)  # what could not be checked, and why
    proof = models.JSONField(null=True, blank=True)  # how to re-check the signature result
    sources = models.JSONField(default=list, blank=True)  # where it was found
    resolution = models.CharField(max_length=8, choices=Resolution.choices, default=Resolution.OPEN)
    times_seen = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class RegisteredCluster(models.Model):
    """A cluster whose owner proved control of it, so leaks can be routed to them.

    account is the SSOJet user who registered it ("" when sign-in is off): only they
    see it in their list or can remove it. Matching leaks to owners uses every entry.
    """

    class Method(models.TextChoices):
        TOKEN = "token"  # a token from the cluster, made for a KubeProof code
        CERTIFICATE = "certificate"  # a certificate signed by the cluster's CA

    account = models.CharField(max_length=255, default="", blank=True, db_index=True)
    owner_name = models.CharField(max_length=120)
    contact = models.CharField(max_length=254)
    method = models.CharField(max_length=12, choices=Method.choices)
    issuer = models.TextField(null=True, blank=True, db_index=True)
    ca_fingerprint = models.CharField(max_length=64, null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class RegistrationChallenge(models.Model):
    """A one-time code the owner puts into their proof. It ties the proof to this request."""

    account = models.CharField(max_length=255, default="", blank=True)
    nonce = models.CharField(max_length=32, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
