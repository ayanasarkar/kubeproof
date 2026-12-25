from django.db import models


class Finding(models.Model):
    """Result of one analysis. The credential itself is never a field here."""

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
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
