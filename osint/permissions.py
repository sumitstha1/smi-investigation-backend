from accounts.models import Role
from rest_framework import permissions


class OSINTPermission(permissions.BasePermission):
    """Enhanced OSINT permissions with object-level checks."""
    
    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False

        if view.action in ("list", "retrieve"):
            return True

        if view.action == "run":
            return user.role in (Role.ADMIN, Role.INVESTIGATOR, Role.SUPERVISOR)

        return False

    def has_object_permission(self, request, view, obj):
        """Object-level permission checks for OSINT results."""
        user = request.user
        
        # Admins have full access
        if user.role == Role.ADMIN:
            return True
        
        # Read operations allowed for all authenticated users
        if view.action in ("list", "retrieve"):
            return True
        
        # Run permission already checked in has_permission
        return False
