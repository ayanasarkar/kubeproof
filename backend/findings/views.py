from rest_framework.decorators import api_view
from rest_framework.response import Response

from .analyze import analyze
from .parser import ParseError
from .serializers import FindingSerializer


@api_view(["POST"])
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
