from rest_framework import serializers

from .models import Finding


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = "__all__"


class ResolutionSerializer(serializers.Serializer):
    resolution = serializers.ChoiceField(choices=Finding.Resolution.choices)
