from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.response import Response

from . import registry, report, samples
from .analyze import analyze
from .auth import SignedIn, account_of
from .models import Finding, RegisteredCluster
from .parser import ParseError
from .serializers import FindingSerializer, RegisteredClusterSerializer, ResolutionSerializer
from .throttles import AnalyzeThrottle, RegistryThrottle

LIST_LIMIT = 200


def _body(request):
    return request.data if isinstance(request.data, dict) else {}


def _find(pk):
    return get_object_or_404(Finding, pk=pk)


@api_view(["POST"])
@throttle_classes([AnalyzeThrottle])
def analyze_view(request):
    """Open on purpose: the scanner on this computer sends findings without signing in."""
    data = _body(request)
    credential, sample, source = data.get("credential"), data.get("server_cert"), data.get("source")
    if not isinstance(credential, str) or not all(v is None or isinstance(v, str) for v in (sample, source)):
        return Response({"error": "Send a text field named 'credential'."}, status=400)
    try:
        finding = analyze(credential, sample, source)
    except ParseError as error:
        return Response({"error": str(error)}, status=400)
    return Response(FindingSerializer(finding).data, status=201)


@api_view(["GET"])
@permission_classes([SignedIn])
def finding_list(request):
    return Response(FindingSerializer(Finding.objects.all()[:LIST_LIMIT], many=True).data)


@api_view(["GET", "PATCH"])
@permission_classes([SignedIn])
def finding_detail(request, pk):
    finding = _find(pk)
    if request.method == "PATCH":
        data = ResolutionSerializer(data=request.data)
        if not data.is_valid():
            return Response({"error": "resolution must be open, reported or rotated."}, status=400)
        finding.resolution = data.validated_data["resolution"]
        finding.save(update_fields=["resolution"])
    return Response(FindingSerializer(finding).data)


@api_view(["GET"])
@permission_classes([SignedIn])
def finding_report(request, pk):
    return Response({"text": report.build(_find(pk))})


@api_view(["GET"])
def health(request):
    """For the host's health check."""
    return Response({"ok": True})


@api_view(["GET"])
def sample_list(request):
    return Response(samples.load())


@api_view(["POST"])
@permission_classes([SignedIn])
@throttle_classes([RegistryThrottle])
def registry_challenge(request):
    return Response(registry.new_challenge(account_of(request)), status=201)


@api_view(["GET", "POST"])
@permission_classes([SignedIn])
@throttle_classes([RegistryThrottle])
def registry_list(request):
    account = account_of(request)
    if request.method == "POST":
        try:
            entry = registry.register(account, _body(request))
        except registry.RegistryError as error:
            return Response({"error": str(error)}, status=400)
        return Response(RegisteredClusterSerializer(entry).data, status=201)
    entries = RegisteredCluster.objects.filter(account=account)[:LIST_LIMIT]
    return Response(RegisteredClusterSerializer(entries, many=True).data)


@api_view(["DELETE"])
@permission_classes([SignedIn])
def registry_detail(request, pk):
    get_object_or_404(RegisteredCluster, pk=pk, account=account_of(request)).delete()
    return Response(status=204)
