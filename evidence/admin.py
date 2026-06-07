from django.contrib import admin

from .models import Evidence


@admin.register(Evidence)
class EvidenceAdmin(admin.ModelAdmin):
    list_display = ("title", "case", "evidence_type", "uploaded_by", "created_at")
    search_fields = ("title", "description", "file_name", "source_platform")


from .models import HashRecord


@admin.register(HashRecord)
class HashRecordAdmin(admin.ModelAdmin):
    list_display = ("evidence", "algorithm", "hex_value", "created_at")
    readonly_fields = ("evidence", "algorithm", "hex_value", "created_at")
    search_fields = ("hex_value",)

from .models import EvidenceAuditLog


@admin.register(EvidenceAuditLog)
class EvidenceAuditLogAdmin(admin.ModelAdmin):
    list_display = ("evidence", "action", "user", "ip_address", "timestamp", "entry_hash")
    readonly_fields = ("evidence", "action", "user", "ip_address", "details", "timestamp", "entry_hash")
    search_fields = ("ip_address", "details")
