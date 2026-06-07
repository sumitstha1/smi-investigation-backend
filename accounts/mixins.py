from rest_framework import permissions
from accounts.models import Role


class PermissionAuditMixin:
    """Mixin to add permission audit logging to viewsets."""
    
    def check_permissions(self, request):
        """Override to log permission checks."""
        try:
            super().check_permissions(request)
        except permissions.PermissionDenied:
            # Log permission denial
            from accounts.models import AuthAuditLog
            try:
                AuthAuditLog.objects.create(
                    user=request.user if request.user.is_authenticated else None,
                    event="permission_denied",
                    ip_address=request.META.get("REMOTE_ADDR"),
                )
            except Exception:
                pass
            raise


class AdminOrReadOnlyMixin:
    """Mixin for views that allow admins full access and others read-only."""
    
    def get_permissions(self):
        if self.action in ("list", "retrieve"):
            return [permissions.IsAuthenticated()]
        return [permissions.IsAuthenticated(), permissions.IsAdminUser()]


class RoleBasedActionMixin:
    """Mixin to standardize role-based action permissions."""
    
    def get_permissions(self):
        """Get permissions based on user role and action."""
        user = self.request.user
        
        # Admins have full access
        if user and user.is_authenticated and user.role == Role.ADMIN:
            return [permissions.IsAuthenticated()]
        
        # Define role-action mappings
        role_actions = {
            Role.INVESTIGATOR: ["list", "retrieve", "create", "update"],
            Role.SUPERVISOR: ["list", "retrieve", "create", "update", "assign"],
            Role.VIEWER: ["list", "retrieve"],
        }
        
        allowed_actions = role_actions.get(user.role if user and user.is_authenticated else Role.VIEWER, [])
        
        if self.action in allowed_actions:
            return [permissions.IsAuthenticated()]
        
        return [permissions.IsAuthenticated()]
