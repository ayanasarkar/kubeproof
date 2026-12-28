"""Who is asking, and which workspace they act in.

Three ways in:

- A person signed in with SSOJet (official SDK). The session is an encrypted httpOnly
  cookie, so no token ever reaches the browser's JavaScript. On first sign-in they get
  their own workspace.
- The scanner, with a workspace API key: "Authorization: Bearer kp_...". KubeProof keeps
  only the key's SHA-256.
- Sign-in switched off (a laptop or a private demo): everything is one local workspace.

Agents are separate: they sign every request with their own key (see agentapi.py).
"""
import hashlib
import secrets
from dataclasses import dataclass

from django.conf import settings
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET
from rest_framework.exceptions import APIException, PermissionDenied
from rest_framework.permissions import BasePermission

from .models import ApiKey, Membership, Workspace

KEY_PREFIX = "kp_"


class SignInRequired(APIException):
    status_code = 401
    default_detail = "Sign in first."


@dataclass
class Context:
    workspace: Workspace
    account: str  # the SSOJet subject, "key:<prefix>" for the scanner, "" when sign-in is off
    via: str      # session, api_key or local
    role: str = Membership.Role.OWNER


def session_of(request):
    """The signed-in SSOJet session, or None (also when sign-in is off)."""
    if not settings.SSOJET:
        return None
    session = getattr(request, "ssojet_session", None)
    return session if session else None


def account_of(request):
    """The signed-in user's id, or "" when sign-in is off."""
    session = session_of(request)
    return str(session.user["sub"])[:255] if session else ""


def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def new_api_key(workspace, name, created_by):
    """Returns (ApiKey, the key). The key is shown once and never stored."""
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    entry = ApiKey.objects.create(workspace=workspace, name=name, prefix=key[:10],
                                  key_hash=hash_key(key), created_by=created_by)
    return entry, key


def local_workspace():
    return Workspace.objects.order_by("id").first() or Workspace.objects.create(name="Local")


@transaction.atomic
def _workspace_for(account, email):
    membership = Membership.objects.select_related("workspace").filter(account=account).order_by("id").first()
    if membership:
        return membership.workspace, membership.role
    name = f"{email}'s workspace" if email else "My workspace"
    workspace = Workspace.objects.create(name=name[:120])
    Membership.objects.create(workspace=workspace, account=account, role=Membership.Role.OWNER)
    return workspace, Membership.Role.OWNER


def _from_api_key(request):
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if not header.startswith("Bearer " + KEY_PREFIX):
        return None
    key = ApiKey.objects.select_related("workspace").filter(
        key_hash=hash_key(header[len("Bearer "):].strip()), revoked_at__isnull=True).first()
    if key is None:
        raise SignInRequired("This API key is not valid. Make a new one under Settings.")
    now = timezone.now()
    if key.last_used_at is None or (now - key.last_used_at).total_seconds() > 60:
        ApiKey.objects.filter(pk=key.pk).update(last_used_at=now)
    return Context(key.workspace, f"key:{key.prefix}", "api_key", Membership.Role.MEMBER)


def context_of(request):
    """The Context for this request, or None when nobody is signed in."""
    if hasattr(request, "_kubeproof_context"):
        return request._kubeproof_context
    context = _from_api_key(request)
    if context is None:
        if settings.SSOJET:
            session = session_of(request)
            if session:
                account = str(session.user["sub"])[:255]
                workspace, role = _workspace_for(account, session.user.get("email") or "")
                context = Context(workspace, account, "session", role)
        else:
            context = Context(local_workspace(), "", "local")
    request._kubeproof_context = context
    return context


class SignedIn(BasePermission):
    """A person: signed in, or sign-in is off. Scanner keys cannot read or change findings."""

    def has_permission(self, request, view):
        context = context_of(request)
        if context is None:
            raise SignInRequired()
        if context.via == "api_key":
            raise PermissionDenied("An API key can only send findings. Sign in to read them.")
        return True


class CanSubmit(BasePermission):
    """A person, or the scanner with a workspace API key."""

    def has_permission(self, request, view):
        if context_of(request) is None:
            raise SignInRequired("Sign in, or send a workspace API key: Authorization: Bearer kp_...")
        return True


@require_GET
def session_view(request):
    """Tells the dashboard whether sign-in is on, and who is signed in."""
    if not settings.SSOJET:
        return JsonResponse({"enabled": False, "user": None})
    session = getattr(request, "ssojet_session", None)
    user = (session.user.get("email") or session.user["sub"]) if session else None
    return JsonResponse({"enabled": True, "user": user})
