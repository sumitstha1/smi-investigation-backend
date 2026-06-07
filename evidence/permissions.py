from rest_framework import permissions

from accounts.models import Role


class EvidencePermission(permissions.BasePermission):
    """Enhanced evidence permissions with object-level checks."""
    
    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False

        if view.action in ("list", "retrieve"):
            return True

        if view.action in ("audit", "download", "verify", "export"):
            return user.role in (Role.ADMIN, Role.INVESTIGATOR, Role.SUPERVISOR, Role.VIEWER)

        if view.action in ("create", "upload"):
            return user.role in (Role.ADMIN, Role.INVESTIGATOR, Role.SUPERVISOR)

        if view.action in ("destroy",):
            return user.role == Role.ADMIN

        return False

    def has_object_permission(self, request, view, obj):
        """Object-level permission checks for evidence."""
        user = request.user
        
        # Admins have full access
        if user.role == Role.ADMIN:
            return True
        
        # Read operations allowed for all authenticated users
        if view.action in ("retrieve", "audit", "download", "verify", "export"):
            return True
        
        # Upload/create permission already checked in has_permission
        return False
