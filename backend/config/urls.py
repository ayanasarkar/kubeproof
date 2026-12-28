from django.conf import settings
from django.urls import include, path, re_path

from findings.auth import session_view
from findings.http import site_index

urlpatterns = [
    path("api/", include("findings.urls")),
    path("auth/session", session_view),
]
if settings.SSOJET:
    urlpatterns.append(path("auth/", include("ssojet.django.urls")))  # login, callback, logout
if settings.FRONTEND_DIST:
    # One server for the site and the API: every other path gets the site, which routes itself.
    urlpatterns.append(re_path(r"^(?!api/|auth/).*$", site_index))

handler404 = "findings.http.not_found"
