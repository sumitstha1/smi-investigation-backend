from django.conf import settings
from django.db import models


class Case(models.Model):
    class Category(models.TextChoices):
        FRAUD = "fraud", "Fraud"
        HARASSMENT = "harassment", "Harassment"
        COPYRIGHT = "copyright", "Copyright"
        OTHER = "other", "Other"

    class Priority(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        IN_PROGRESS = "in_progress", "In Progress"
        RESOLVED = "resolved", "Resolved"
        ARCHIVED = "archived", "Archived"

    case_number = models.CharField(max_length=64, unique=True)
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    category = models.CharField(max_length=32, choices=Category.choices, default=Category.OTHER)
    priority = models.CharField(max_length=16, choices=Priority.choices, default=Priority.MEDIUM)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.OPEN)
    assigned = models.ManyToManyField(settings.AUTH_USER_MODEL, related_name="cases", blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, related_name="created_cases", on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_archived = models.BooleanField(default=False)
    locked_by = models.ForeignKey(settings.AUTH_USER_MODEL, related_name="locks", null=True, blank=True, on_delete=models.SET_NULL)
    locked_at = models.DateTimeField(null=True, blank=True)

    def archive(self):
        self.is_archived = True
        self.status = self.Status.ARCHIVED
        self.save()

    def __str__(self):
        return f"{self.case_number} - {self.title}"


class CaseAuditLog(models.Model):
    case = models.ForeignKey(Case, related_name="audit_logs", on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    event = models.CharField(max_length=128)
    details = models.JSONField(blank=True, null=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    entry_hash = models.CharField(max_length=64, db_index=True)

    class Meta:
        ordering = ["-timestamp"]

    def save(self, *args, **kwargs):
        # Compute entry hash before saving
        import hashlib
        import json
        hash_data = {
            "case_id": self.case_id,
            "user_id": self.user_id,
            "event": self.event,
            "details": self.details,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }
        self.entry_hash = hashlib.sha256(json.dumps(hash_data, sort_keys=True).encode()).hexdigest()
        super().save(*args, **kwargs)
