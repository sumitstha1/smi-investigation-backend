from rest_framework import permissions

from accounts.models import Role


class ReportPermission(permissions.BasePermission):
    """Enhanced report permissions with object-level checks."""
    
    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False
        
        if view.action in ("list", "retrieve", "download"):
            return True
        
        if view.action in ("generate",):
            return user.role in (Role.ADMIN, Role.INVESTIGATOR, Role.SUPERVISOR)
        
        return False

    def has_object_permission(self, request, view, obj):
        """Object-level permission checks for reports."""
        user = request.user
        
        # Admins have full access
        if user.role == Role.ADMIN:
            return True
        
        # Read operations allowed for all authenticated users
        if view.action in ("retrieve", "download"):
            return True
        
        # Generate permission already checked in has_permission
        return False
