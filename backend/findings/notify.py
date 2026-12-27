"""Tell n8n about urgent findings. The credential and its fingerprint are never sent."""
import logging

import requests
from django.conf import settings
from django.db import transaction

log = logging.getLogger(__name__)
URGENT = ("high", "critical")


def payload(finding):
    url = f"{settings.APP_BASE_URL.rstrip('/')}/findings/{finding.id}" if settings.APP_BASE_URL else None
    return {
        "event": "finding.urgent",
        "id": finding.id,
        "risk": finding.risk,
        "risk_reasons": finding.risk_reasons,
        "status": finding.status,
        "type": finding.type,
        "cluster": finding.cluster,
        "owners": [{k: o[k] for k in ("name", "confidence", "contact") if k in o} for o in finding.owners],
        "sources": finding.sources,
        "url": url,
    }


def send(body):
    headers = {"X-KubeProof-Secret": settings.N8N_WEBHOOK_SECRET} if settings.N8N_WEBHOOK_SECRET else {}
    try:
        requests.post(settings.N8N_WEBHOOK_URL, json=body, headers=headers, timeout=3, allow_redirects=False)
    except requests.RequestException:
        log.warning("Could not reach the alert webhook for finding %s", body["id"])


def finding_saved(finding, previous_risk):
    """Alert once when a finding first becomes high or critical."""
    if not settings.N8N_WEBHOOK_URL or finding.risk not in URGENT or previous_risk in URGENT:
        return
    body = payload(finding)
    transaction.on_commit(lambda: send(body))
