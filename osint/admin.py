from django.contrib import admin

from .models import OSINTResult


@admin.register(OSINTResult)
class OSINTResultAdmin(admin.ModelAdmin):
    list_display = ("case", "tool", "target_kind", "target_value", "status", "created_by", "created_at")
    readonly_fields = ("case", "evidence", "created_by", "tool", "target_kind", "target_value", "command_line", "status", "exit_code", "stdout", "stderr", "result_data", "created_at")
    search_fields = ("target_value", "stdout", "stderr")
