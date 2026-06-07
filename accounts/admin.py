from django.contrib import admin

from .models import User, AuthAuditLog, UserSession


@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ("id", "username", "email", "role")


@admin.register(AuthAuditLog)
class AuthAuditAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "event", "ip_address", "timestamp", "entry_hash")
    readonly_fields = ("entry_hash",)


@admin.register(UserSession)
class UserSessionAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "ip_address", "device_fingerprint", "created_at", "last_used_at", "is_revoked")
    list_filter = ("is_revoked", "created_at")
    readonly_fields = ("refresh_token_jti", "device_fingerprint", "created_at", "last_used_at", "revoked_at")
