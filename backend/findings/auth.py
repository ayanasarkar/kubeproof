"""Who may read findings. Sign-in is done by SSOJet's official SDK.

The SDK runs the OpenID Connect login and keeps the session in an encrypted,
httpOnly cookie, so no token ever reaches the browser's JavaScript.

Analyzing stays open, so the scanner on your own computer can send findings
without signing in. Reading findings and registering clusters need sign-in.
"""
from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.http import require_GET
from rest_framework.exceptions import APIException
from rest_framework.permissions import BasePermission


class SignInRequired(APIException):
    status_code = 401
    default_detail = "Sign in first."


def session_of(request):
    """The signed-in SSOJet session, or None (also when sign-in is off)."""
    if not settings.SSOJET:
        return None
    session = request.ssojet_session
    return session if session else None


def account_of(request):
    """The signed-in user's id, or "" when sign-in is off."""
    session = session_of(request)
    return str(session.user["sub"])[:255] if session else ""


class SignedIn(BasePermission):
    def has_permission(self, request, view):
        if settings.SSOJET and not request.ssojet_session:
            raise SignInRequired()
        return True


@require_GET
def session_view(request):
    """Tells the dashboard whether sign-in is on, and who is signed in."""
    if not settings.SSOJET:
        return JsonResponse({"enabled": False, "user": None})
    session = request.ssojet_session
    user = (session.user.get("email") or session.user["sub"]) if session else None
    return JsonResponse({"enabled": True, "user": user})
