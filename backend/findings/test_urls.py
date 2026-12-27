"""URLs with sign-in switched on, for test_auth.py."""
from django.urls import include, path

from .auth import session_view

urlpatterns = [
    path("api/", include("findings.urls")),
    path("auth/session", session_view),
    path("auth/", include("ssojet.django.urls")),
]
