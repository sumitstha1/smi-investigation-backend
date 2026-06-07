from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

from cases.models import Case

from pathlib import Path
from .models import Evidence
from .models import HashRecord
from .models import EvidenceAuditLog
from .services import compute_hashes
from rest_framework import serializers as drf_serializers
from timeline.services import record_evidence_uploaded
from .validators import sanitize_filename, validate_magic_number, validate_file_content, validate_file_size


ALLOWED_MIME_TYPES = {
    "image/jpeg",
    "image/png",
    "image/webp",
    "video/mp4",
    "video/quicktime",
    "application/pdf",
    "text/plain",
    "application/json",
}

MAX_FILE_SIZE = 200 * 1024 * 1024  # 200 MB
ALLOWED_UPLOAD_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".webp",
    ".mp4",
    ".mov",
    ".pdf",
    ".txt",
    ".json",
}


class EvidenceSerializer(serializers.ModelSerializer):
    hashes = drf_serializers.SerializerMethodField(read_only=True)
    class Meta:
        model = Evidence
        fields = [
            "id",
            "case",
            "evidence_type",
            "title",
            "description",
            "source_platform",
            "file",
            "file_name",
            "file_size",
            "mime_type",
            "hashes",
            "original_url",
            "uploaded_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["file_name", "file_size", "mime_type", "uploaded_by", "created_at", "updated_at"]

    def validate_case(self, value):
        if not isinstance(value, Case):
            raise serializers.ValidationError("Invalid case reference")
        return value

    def validate_file(self, file_obj):
        if file_obj is None:
            raise serializers.ValidationError("File is required")
        
        # Validate file size
        validate_file_size(file_obj, MAX_FILE_SIZE)
        
        # Sanitize filename
        original_name = getattr(file_obj, "name", "") or ""
        sanitized_name = sanitize_filename(original_name)
        
        # Validate MIME type
        content_type = getattr(file_obj, "content_type", None) or ""
        if content_type not in ALLOWED_MIME_TYPES:
            raise serializers.ValidationError("Unsupported file type")
        
        # Validate file extension
        extension = Path(sanitized_name).suffix.lower()
        if extension and extension not in ALLOWED_UPLOAD_EXTENSIONS:
            raise serializers.ValidationError("Unsupported file extension")
        
        # Validate magic number (file signature)
        try:
            validate_magic_number(file_obj, content_type)
        except ValidationError as e:
            raise serializers.ValidationError(str(e))
        
        # Validate file content for suspicious patterns
        try:
            validate_file_content(file_obj)
        except ValidationError as e:
            raise serializers.ValidationError(str(e))
        
        # Update file object name to sanitized version
        if hasattr(file_obj, 'name'):
            file_obj.name = sanitized_name
        
        return file_obj

    def create(self, validated_data):
        request = self.context.get("request")
        file_obj = validated_data["file"]
        validated_data["file_name"] = getattr(file_obj, "name", "upload")
        validated_data["file_size"] = file_obj.size
        validated_data["mime_type"] = getattr(file_obj, "content_type", "")
        validated_data["uploaded_by"] = request.user if request else None
        # Save evidence first, then compute and store immutable hash records
        evidence = super().create(validated_data)

        try:
            hashes = compute_hashes(evidence.file)
            # create HashRecord entries for both algorithms
            for algo, hexv in hashes.items():
                # avoid duplicate creation for same evidence+algorithm+hex
                HashRecord.objects.create(evidence=evidence, algorithm=algo, hex_value=hexv)
        except Exception:
            # If hashing fails, we still return the evidence, but do not block upload
            pass

        try:
            record_evidence_uploaded(case=evidence.case, evidence=evidence, user=request.user if request else None)
        except Exception:
            pass

        return evidence

    def get_hashes(self, obj):
        return [{"algorithm": r.algorithm, "hex_value": r.hex_value, "created_at": r.created_at} for r in obj.hash_records.all()]


class EvidenceAuditLogSerializer(serializers.ModelSerializer):
    user_id = serializers.IntegerField(source="user.id", read_only=True)

    class Meta:
        model = EvidenceAuditLog
        fields = ["id", "evidence", "user_id", "action", "ip_address", "details", "timestamp"]
        read_only_fields = fields
