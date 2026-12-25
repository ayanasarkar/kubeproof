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
    resolution = models.CharField(max_length=8, choices=Resolution.choices, default=Resolution.OPEN)
    times_seen = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]
