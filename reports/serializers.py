from rest_framework import serializers

from .models import CaseReport


class CaseReportSerializer(serializers.ModelSerializer):
    generated_by_id = serializers.IntegerField(source="generated_by.id", read_only=True)
    download_url = serializers.SerializerMethodField()

    class Meta:
        model = CaseReport
        fields = [
            "id",
            "case",
            "generated_by_id",
            "title",
            "file_name",
            "file_size",
            "report_sha256",
            "report_data",
            "download_url",
            "created_at",
        ]
        read_only_fields = fields

    def get_download_url(self, obj):
        request = self.context.get("request")
        if request is None:
            return None
        return request.build_absolute_uri(f"/api/reports/{obj.id}/download/")
