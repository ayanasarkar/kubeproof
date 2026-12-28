"""Re-check the public signs for every finding that may still be alive.

    python manage.py recheck                 # once, for a cron job
    python manage.py recheck --loop          # forever, as a worker (every --interval seconds)

A sign of death (a key removed from the issuer, an issuer page that is gone, a
replaced CA) is only believed once two checks, DEAD_CONFIRM_SECONDS apart, both see
it. Nothing here ever uses a credential.
"""
import time
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from ... import lifecycle, liveness
from ...models import Finding


def recheck_all(older_than_seconds=0, limit=500):
    """Returns (checked, changed)."""
    cutoff = timezone.now() - timedelta(seconds=older_than_seconds)
    due = Finding.objects.filter(liveness__in=liveness.OPEN).filter(
        liveness_checked_at__isnull=True) | Finding.objects.filter(
        liveness__in=liveness.OPEN, liveness_checked_at__lt=cutoff)
    checked = changed = 0
    for finding in due.select_related("workspace").order_by("liveness_checked_at")[:limit]:
        checked += 1
        change = liveness.recheck_public(finding)
        if change:
            state, source, reasons, evidence = change
            changed += lifecycle.transition(finding, state, source, reasons, kind="rechecked", evidence=evidence)
        else:
            finding.liveness_checked_at = timezone.now()
            finding.save(update_fields=["liveness_checked_at", "liveness_evidence"])
    return checked, changed


class Command(BaseCommand):
    help = "Re-check public signs of death for open findings. Never uses a credential."

    def add_arguments(self, parser):
        parser.add_argument("--loop", action="store_true", help="keep running")
        parser.add_argument("--interval", type=int, default=300, help="seconds between rounds (with --loop)")

    def handle(self, *args, **options):
        while True:
            checked, changed = recheck_all(older_than_seconds=options["interval"] // 2 if options["loop"] else 0)
            self.stdout.write(f"Checked {checked} finding(s), {changed} changed.")
            if not options["loop"]:
                return
            time.sleep(options["interval"])
