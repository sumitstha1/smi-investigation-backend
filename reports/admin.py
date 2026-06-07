from django.contrib import admin

from .models import CaseReport


@admin.register(CaseReport)
class CaseReportAdmin(admin.ModelAdmin):
    list_display = ("case", "title", "generated_by", "report_sha256", "created_at")
    readonly_fields = ("case", "generated_by", "title", "pdf_file", "file_name", "file_size", "report_sha256", "report_data", "created_at")
    search_fields = ("title", "file_name", "report_sha256")
