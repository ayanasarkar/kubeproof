from django.conf import settings
from django.urls import include, path

from findings.auth import session_view

urlpatterns = [
    path("api/", include("findings.urls")),
    path("auth/session", session_view),
]
if settings.SSOJET:
    urlpatterns.append(path("auth/", include("ssojet.django.urls")))  # login, callback, logout

handler404 = "findings.http.not_found"
