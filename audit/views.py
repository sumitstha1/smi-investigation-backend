from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from accounts.models import Role
from .services import verify_all_audit_logs, get_tampered_audit_logs


class AuditIntegrityViewSet(viewsets.ViewSet):
    """ViewSet for audit log integrity verification."""
    
    permission_classes = [IsAuthenticated]
    
    def get_permissions(self):
        """Only admins can access audit integrity verification."""
        if self.action in ("verify_all", "get_tampered"):
            return [IsAuthenticated()]
        return super().get_permissions()
    
    @action(detail=False, methods=["get"], url_path="verify-all")
    def verify_all(self, request):
        """Verify integrity of all audit logs in the system."""
        if request.user.role != Role.ADMIN:
            return Response(
                {"detail": "Only admins can verify audit integrity"},
                status=status.HTTP_403_FORBIDDEN
            )
        
        results = verify_all_audit_logs()
        return Response(results)
    
    @action(detail=False, methods=["get"], url_path="tampered")
    def get_tampered(self, request):
        """Get IDs of all audit logs that have been tampered with."""
        if request.user.role != Role.ADMIN:
            return Response(
                {"detail": "Only admins can check for tampered logs"},
                status=status.HTTP_403_FORBIDDEN
            )
        
        tampered = get_tampered_audit_logs()
        return Response(tampered)
