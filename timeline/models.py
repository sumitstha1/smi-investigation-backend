from django.conf import settings
from django.db import models


class TimelineEvent(models.Model):
    class EventType(models.TextChoices):
        CASE_CREATED = "case_created", "Case Created"
        EVIDENCE_UPLOADED = "evidence_uploaded", "Evidence Uploaded"
        EVIDENCE_VERIFIED = "evidence_verified", "Evidence Verified"
        REPORT_GENERATED = "report_generated", "Report Generated"

    case = models.ForeignKey("cases.Case", related_name="timeline_events", on_delete=models.CASCADE)
    evidence = models.ForeignKey("evidence.Evidence", related_name="timeline_events", null=True, blank=True, on_delete=models.SET_NULL)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    event_type = models.CharField(max_length=64, choices=EventType.choices)
    title = models.CharField(max_length=255)
    details = models.JSONField(default=dict, blank=True)
    source = models.CharField(max_length=64, default="system")
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [models.Index(fields=["case", "event_type", "timestamp"])]

    def __str__(self):
        return f"{self.case_id} - {self.event_type}"