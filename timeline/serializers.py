from rest_framework import serializers

from .models import TimelineEvent


class TimelineEventSerializer(serializers.ModelSerializer):
    user_id = serializers.IntegerField(source="user.id", read_only=True)
    evidence_id = serializers.IntegerField(source="evidence.id", read_only=True)

    class Meta:
        model = TimelineEvent
        fields = ["id", "case", "evidence_id", "user_id", "event_type", "title", "details", "source", "timestamp"]
        read_only_fields = fields