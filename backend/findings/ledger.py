"""An append-only, hash-chained record of everything that changes a finding's fate.

Each workspace has its own chain. Entry n stores the hash of entry n-1, so changing
or deleting any entry breaks every hash after it, and verify() says where.

    entry_hash = SHA-256( prev_hash "\n" seq "\n" kind "\n" canonical(body) )
"""
import hashlib

from django.db import transaction

from .models import LedgerEntry, Workspace
from .signing import canonical

GENESIS = "0" * 64


def _hash(prev_hash, seq, kind, body):
    data = b"%s\n%d\n%s\n%s" % (prev_hash.encode(), seq, kind.encode(), canonical(body))
    return hashlib.sha256(data).hexdigest()


@transaction.atomic
def append(workspace, kind, body):
    Workspace.objects.select_for_update().filter(pk=workspace.pk).first()  # one writer per chain
    last = LedgerEntry.objects.filter(workspace=workspace).order_by("-seq").first()
    prev_hash, seq = (last.entry_hash, last.seq + 1) if last else (GENESIS, 1)
    return LedgerEntry.objects.create(workspace=workspace, seq=seq, kind=kind, body=body,
                                      prev_hash=prev_hash, entry_hash=_hash(prev_hash, seq, kind, body))


def verify(workspace):
    """Recompute the chain. Returns {"ok", "length", "head", "broken_at"}."""
    prev_hash, length = GENESIS, 0
    for entry in LedgerEntry.objects.filter(workspace=workspace).order_by("seq").iterator():
        length += 1
        if entry.seq != length or entry.prev_hash != prev_hash or \
                entry.entry_hash != _hash(prev_hash, entry.seq, entry.kind, entry.body):
            return {"ok": False, "length": length, "head": prev_hash, "broken_at": entry.seq}
        prev_hash = entry.entry_hash
    return {"ok": True, "length": length, "head": prev_hash, "broken_at": None}
