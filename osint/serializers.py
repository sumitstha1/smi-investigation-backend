from rest_framework import serializers

from .models import OSINTResult


class OSINTResultSerializer(serializers.ModelSerializer):
    created_by_id = serializers.IntegerField(source="created_by.id", read_only=True)
    evidence_id = serializers.IntegerField(source="evidence.id", read_only=True)

    class Meta:
        model = OSINTResult
        fields = [
            "id",
            "case",
            "evidence_id",
            "created_by_id",
            "tool",
            "target_kind",
            "target_value",
            "command_line",
            "status",
            "exit_code",
            "stdout",
            "stderr",
            "result_data",
            "created_at",
        ]
        read_only_fields = fields
