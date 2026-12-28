"""Small things every API response needs, and the browser-facing security rules."""
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from rest_framework.views import exception_handler

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

# The API only ever returns JSON: nothing in it may run, load or be framed.
API_POLICY = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
# The website: its own scripts, styles and fonts only. Inline styles are kept for the
# small style attributes React writes; no inline scripts are allowed.
SITE_POLICY = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
               "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
PERMISSIONS = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"


def no_store(get_response):
    """Findings are sensitive: no browser or proxy should keep a copy."""
    def middleware(request):
        response = get_response(request)
        response["Cache-Control"] = "no-store"
        return response
    return middleware


def security_headers(get_response):
    def middleware(request):
        response = get_response(request)
        api = request.path.startswith(("/api/", "/auth/session"))
        response.setdefault("Content-Security-Policy", API_POLICY if api else SITE_POLICY)
        response.setdefault("Permissions-Policy", PERMISSIONS)
        response.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        return response
    return middleware


def _origin(url):
    parts = urlsplit(url or "")
    return f"{parts.scheme}://{parts.netloc}".lower() if parts.scheme and parts.netloc else ""


def _trusted_origins(request):
    trusted = {_origin(o) for o in settings.CORS_ALLOWED_ORIGINS}
    trusted.add(_origin(settings.APP_BASE_URL))
    trusted.add(_origin(request.build_absolute_uri("/")))
    trusted.discard("")
    return trusted


def same_origin_writes(get_response):
    """A browser that carries the sign-in cookie may only change things from the site's own
    pages. The cookie is SameSite=Lax already; this checks the Origin header as well, so a
    page on another address can never act for a signed-in person.

    Requests without the cookie (the scanner with its API key, agents with their signature,
    a script) are not affected: they cannot borrow anyone's session.
    """
    def middleware(request):
        if request.method in UNSAFE and request.path.startswith("/api/") and \
                any(name.startswith("__ssojet") for name in request.COOKIES):
            origin = request.headers.get("Origin") or _origin(request.headers.get("Referer"))
            if _origin(origin) not in _trusted_origins(request):
                return JsonResponse({"error": "This change must come from the KubeProof site itself."}, status=403)
        return get_response(request)
    return middleware


def errors(exc, context):
    """Every error has the shape in API.md: {"error": "message"}."""
    response = exception_handler(exc, context)
    if response is not None and isinstance(response.data, dict) and "detail" in response.data:
        response.data = {"error": str(response.data["detail"])}
    return response


def not_found(request, exception):
    return JsonResponse({"error": "Not found."}, status=404)


def site_index(request):
    """The built website's index.html, for any path that is not the API."""
    index = Path(settings.FRONTEND_DIST) / "index.html"
    try:
        return HttpResponse(index.read_bytes(), content_type="text/html; charset=utf-8")
    except OSError:
        return JsonResponse({"error": "The website has not been built."}, status=404)
