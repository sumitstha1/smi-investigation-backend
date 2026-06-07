from django.contrib import admin

from .models import Case, CaseAuditLog


@admin.register(Case)
class CaseAdmin(admin.ModelAdmin):
    list_display = ("case_number", "title", "status", "priority", "created_at")
    search_fields = ("case_number", "title", "description")


@admin.register(CaseAuditLog)
class CaseAuditLogAdmin(admin.ModelAdmin):
    list_display = ("case", "event", "user", "timestamp", "entry_hash")
    readonly_fields = ("case", "event", "user", "details", "timestamp", "entry_hash")
    search_fields = ("event",)
