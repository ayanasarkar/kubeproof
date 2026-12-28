"""Tell n8n about findings that need people. The credential and its fingerprint are never sent.

Events:
  finding.urgent            a finding first became high or critical
  finding.dead              a leaked credential was proven dead (with how long it lived)
  finding.live_unrevocable  an admin certificate was confirmed to still work, and cannot be revoked
  finding.live              the owner's own cluster confirmed a leaked credential still works
"""
import logging

import requests
from django.conf import settings
from django.db import transaction

log = logging.getLogger(__name__)
URGENT = ("high", "critical")
LIVENESS_EVENTS = {"dead": "finding.dead", "live_unrevocable": "finding.live_unrevocable", "live": "finding.live"}


def payload(finding, event="finding.urgent"):
    url = f"{settings.APP_BASE_URL.rstrip('/')}/findings/{finding.id}" if settings.APP_BASE_URL else None
    body = {
        "event": event,
        "id": finding.id,
        "risk": finding.risk,
        "risk_reasons": finding.risk_reasons,
        "status": finding.status,
        "liveness": finding.liveness,
        "liveness_reasons": finding.liveness_reasons,
        "type": finding.type,
        "cluster": finding.cluster,
        "owners": [{k: o[k] for k in ("name", "confidence", "contact") if k in o} for o in finding.owners],
        "sources": finding.sources,
        "url": url,
    }
    if finding.dead_at:
        body["time_to_dead_seconds"] = int((finding.dead_at - finding.created_at).total_seconds())
    return body


def send(body):
    headers = {"X-KubeProof-Secret": settings.N8N_WEBHOOK_SECRET} if settings.N8N_WEBHOOK_SECRET else {}
    try:
        requests.post(settings.N8N_WEBHOOK_URL, json=body, headers=headers, timeout=3, allow_redirects=False)
    except requests.RequestException:
        log.warning("Could not reach the alert webhook for finding %s", body["id"])


def _later(body):
    transaction.on_commit(lambda: send(body))


def finding_saved(finding, previous_risk):
    """Alert once when a finding first becomes high or critical."""
    if not settings.N8N_WEBHOOK_URL or finding.risk not in URGENT or previous_risk in URGENT:
        return
    _later(payload(finding))


def liveness_changed(finding, previous):
    event = LIVENESS_EVENTS.get(finding.liveness)
    if settings.N8N_WEBHOOK_URL and event and previous != finding.liveness:
        _later(payload(finding, event))
