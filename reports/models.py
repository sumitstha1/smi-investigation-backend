from django.conf import settings
from django.db import models


class CaseReport(models.Model):
    case = models.ForeignKey("cases.Case", related_name="reports", on_delete=models.CASCADE)
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    title = models.CharField(max_length=255)
    pdf_file = models.FileField(upload_to="reports/")
    file_name = models.CharField(max_length=255)
    file_size = models.BigIntegerField()
    report_sha256 = models.CharField(max_length=64, db_index=True)
    report_data = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["case", "created_at"])]

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise ValueError("CaseReport entries are immutable and cannot be modified")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("CaseReport entries cannot be deleted")
