from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models


class Evidence(models.Model):
    class EvidenceType(models.TextChoices):
        IMAGE = "image", "Image"
        VIDEO = "video", "Video"
        DOCUMENT = "document", "Document"
        URL = "url", "URL"
        CHAT_LOG = "chat_log", "Chat Log"
        SCREENSHOT = "screenshot", "Screenshot"

    case = models.ForeignKey("cases.Case", related_name="evidence_items", on_delete=models.CASCADE)
    evidence_type = models.CharField(max_length=32, choices=EvidenceType.choices)
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    source_platform = models.CharField(max_length=128, blank=True)
    file = models.FileField(upload_to="evidence/")
    file_name = models.CharField(max_length=255)
    file_size = models.BigIntegerField()
    mime_type = models.CharField(max_length=128)
    original_url = models.URLField(blank=True)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, related_name="uploaded_evidence", on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.case.case_number} - {self.title}"


class HashRecord(models.Model):
    class Algorithm(models.TextChoices):
        SHA256 = "sha256", "SHA256"
        MD5 = "md5", "MD5"

    evidence = models.ForeignKey(Evidence, related_name="hash_records", on_delete=models.CASCADE)
    algorithm = models.CharField(max_length=16, choices=Algorithm.choices)
    hex_value = models.CharField(max_length=128, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["algorithm", "hex_value"])]

    def save(self, *args, **kwargs):
        # Prevent modifying an existing hash record to keep immutability
        if self.pk is not None:
            orig = HashRecord.objects.filter(pk=self.pk).first()
            if orig and (orig.algorithm != self.algorithm or orig.hex_value != self.hex_value):
                raise ValueError("HashRecord is immutable and cannot be modified")
        super().save(*args, **kwargs)


class EvidenceAuditLog(models.Model):
    class Action(models.TextChoices):
        UPLOAD = "upload", "Upload"
        VIEW = "view", "View"
        DOWNLOAD = "download", "Download"
        EDIT = "edit", "Edit Metadata"
        VERIFY = "verify", "Verify"
        EXPORT = "export", "Export"

    evidence = models.ForeignKey(Evidence, related_name="audit_logs", on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    action = models.CharField(max_length=32, choices=Action.choices)
    ip_address = models.CharField(max_length=64, blank=True)
    details = models.JSONField(default=dict, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    entry_hash = models.CharField(max_length=64, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [models.Index(fields=["evidence", "action"])]

    def clean(self):
        if self.details is not None and not isinstance(self.details, dict):
            raise ValidationError({"details": "Details must be a JSON object"})
        if self.ip_address and len(str(self.ip_address)) > 64:
            raise ValidationError({"ip_address": "IP address is too long"})
        if self.action and self.action not in self.Action.values:
            raise ValidationError({"action": "Invalid audit action"})

    def save(self, *args, **kwargs):
        # immutable: once created, do not allow updates
        if self.pk is not None:
            raise ValueError("EvidenceAuditLog entries are immutable and cannot be modified")
        self.full_clean()
        # Compute entry hash before saving
        import hashlib
        import json
        hash_data = {
            "evidence_id": self.evidence_id,
            "user_id": self.user_id,
            "action": self.action,
            "ip_address": self.ip_address,
            "details": self.details,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }
        self.entry_hash = hashlib.sha256(json.dumps(hash_data, sort_keys=True).encode()).hexdigest()
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        # prevent deletion
        raise ValueError("EvidenceAuditLog entries cannot be deleted")
