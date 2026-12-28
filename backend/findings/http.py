"""Small things every API response needs."""
from pathlib import Path

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from rest_framework.views import exception_handler


def no_store(get_response):
    """Findings are sensitive: no browser or proxy should keep a copy."""
    def middleware(request):
        response = get_response(request)
        response["Cache-Control"] = "no-store"
        return response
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
