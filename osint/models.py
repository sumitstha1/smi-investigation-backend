from django.conf import settings
from django.db import models


class OSINTResult(models.Model):
    class Tool(models.TextChoices):
        SHERLOCK = "sherlock", "Sherlock"
        REVERSE_IMAGE = "reverse_image", "Reverse Image"

    class TargetKind(models.TextChoices):
        USERNAME = "username", "Username"
        IMAGE = "image", "Image"

    class Status(models.TextChoices):
        DISABLED = "disabled", "Disabled"
        SUCCESS = "success", "Success"
        FAILED = "failed", "Failed"

    case = models.ForeignKey("cases.Case", related_name="osint_results", on_delete=models.CASCADE)
    evidence = models.ForeignKey("evidence.Evidence", related_name="osint_results", null=True, blank=True, on_delete=models.SET_NULL)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, related_name="osint_results", null=True, blank=True, on_delete=models.SET_NULL)
    tool = models.CharField(max_length=32, choices=Tool.choices)
    target_kind = models.CharField(max_length=32, choices=TargetKind.choices)
    target_value = models.CharField(max_length=255, blank=True)
    command_line = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.SUCCESS)
    exit_code = models.IntegerField(null=True, blank=True)
    stdout = models.TextField(blank=True)
    stderr = models.TextField(blank=True)
    result_data = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["case", "tool", "created_at"]),
            models.Index(fields=["case", "target_kind", "created_at"]),
        ]

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise ValueError("OSINTResult entries are immutable and cannot be modified")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("OSINTResult entries cannot be deleted")
