from rest_framework import permissions

from accounts.models import Role


class CasePermission(permissions.BasePermission):
    """Role-based permissions for case management.

    - Create: Admin, Investigator
    - Update: Admin, Investigator
    - Delete/Archive: Admin
    - Assign: Admin, Supervisor
    - Read: Authenticated users (Viewer can read)
    """

    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False

        if view.action in ("create",):
            return user.role in (Role.ADMIN, Role.INVESTIGATOR)

        if view.action in ("update", "partial_update"):
            return user.role in (Role.ADMIN, Role.INVESTIGATOR)

        if view.action in ("destroy", "archive"):
            return user.role == Role.ADMIN

        if view.action in ("assign",):
            return user.role in (Role.ADMIN, Role.SUPERVISOR)

        # list, retrieve, timeline
        return True

    def has_object_permission(self, request, view, obj):
        # admins always allowed
        if request.user.role == Role.ADMIN:
            return True

        # everyone authenticated can read
        if view.action in ("retrieve", "list", "audit", "timeline"):
            return True

        # If case is archived, only admins can modify
        if obj.is_archived:
            return False

        # Respect locks: only lock owner or admin can modify
        if obj.locked_by and obj.locked_by != request.user:
            return False

        if view.action in ("update", "partial_update"):
            # assigned investigators can update, but some fields are owner-only
            if request.user in obj.assigned.all() or request.user == obj.created_by:
                return True
            return False

        if view.action in ("archive", "assign", "lock", "unlock"):
            # handled in has_permission for role checks
            return True

        return False
