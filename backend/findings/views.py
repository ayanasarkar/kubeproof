from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view, throttle_classes
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle

from . import report
from .analyze import analyze
from .models import Finding
from .parser import ParseError
from .serializers import FindingSerializer, ResolutionSerializer

LIST_LIMIT = 200


class AnalyzeThrottle(AnonRateThrottle):
    scope = "analyze"  # its own budget, so browsing the dashboard never blocks the scanner


def _find(pk):
    return get_object_or_404(Finding, pk=pk)


@api_view(["POST"])
@throttle_classes([AnalyzeThrottle])
def analyze_view(request):
    data = request.data if isinstance(request.data, dict) else {}
    credential = data.get("credential")
    sample = data.get("server_cert")
    if not isinstance(credential, str) or not (sample is None or isinstance(sample, str)):
        return Response({"error": "Send a text field named 'credential'."}, status=400)
    try:
        finding = analyze(credential, sample)
    except ParseError as error:
        return Response({"error": str(error)}, status=400)
    return Response(FindingSerializer(finding).data, status=201)


@api_view(["GET"])
def finding_list(request):
    return Response(FindingSerializer(Finding.objects.all()[:LIST_LIMIT], many=True).data)


@api_view(["GET", "PATCH"])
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
def finding_report(request, pk):
    return Response({"text": report.build(_find(pk))})
