from rest_framework import serializers

from .models import Finding, RegisteredCluster


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = "__all__"


class ResolutionSerializer(serializers.Serializer):
    resolution = serializers.ChoiceField(choices=Finding.Resolution.choices)


class RegisteredClusterSerializer(serializers.ModelSerializer):
    class Meta:
        model = RegisteredCluster
        fields = ["id", "owner_name", "contact", "method", "issuer", "ca_fingerprint", "created_at"]
