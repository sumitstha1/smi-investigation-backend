from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import models


class Role(models.TextChoices):
    ADMIN = "admin", "Admin"
    INVESTIGATOR = "investigator", "Investigator"
    SUPERVISOR = "supervisor", "Supervisor"
    VIEWER = "viewer", "Viewer"


class User(AbstractUser):
    role = models.CharField(max_length=32, choices=Role.choices, default=Role.VIEWER)


class AuthAuditLog(models.Model):
    user = models.ForeignKey(
        "accounts.User", on_delete=models.SET_NULL, null=True, blank=True
    )
    event = models.CharField(max_length=128)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    entry_hash = models.CharField(max_length=64, db_index=True)

    class Meta:
        indexes = [models.Index(fields=["timestamp"]) ]

    def clean(self):
        if self.ip_address and len(str(self.ip_address)) > 45:
            raise ValidationError({"ip_address": "IP address is too long"})
        if self.event and not str(self.event).strip():
            raise ValidationError({"event": "Event is required"})

    def save(self, *args, **kwargs):
        self.full_clean()
        # Compute entry hash before saving
        import hashlib
        import json
        hash_data = {
            "user_id": self.user_id,
            "event": self.event,
            "ip_address": str(self.ip_address) if self.ip_address else None,
            "user_agent": self.user_agent,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }
        self.entry_hash = hashlib.sha256(json.dumps(hash_data, sort_keys=True).encode()).hexdigest()
        super().save(*args, **kwargs)


class UserSession(models.Model):
    """Track user sessions for JWT refresh security."""
    
    user = models.ForeignKey("accounts.User", on_delete=models.CASCADE, related_name="sessions")
    refresh_token_jti = models.CharField(max_length=255, unique=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(null=True, blank=True)
    device_fingerprint = models.CharField(max_length=255, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(auto_now=True)
    is_revoked = models.BooleanField(default=False)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_reason = models.CharField(max_length=255, blank=True)
    
    class Meta:
        indexes = [
            models.Index(fields=["user", "created_at"]),
            models.Index(fields=["refresh_token_jti"]),
            models.Index(fields=["device_fingerprint"]),
        ]
    
    def revoke(self, reason=""):
        """Revoke this session."""
        from django.utils import timezone
        self.is_revoked = True
        self.revoked_at = timezone.now()
        self.revoked_reason = reason
        self.save()
    
    def is_valid(self):
        """Check if this session is still valid."""
        if self.is_revoked:
            return False
        return True
