from django.utils.deprecation import MiddlewareMixin

from .models import AuthAuditLog


class AuthAuditMiddleware(MiddlewareMixin):
    def process_request(self, request):
        user = getattr(request, "user", None)
        ip = request.META.get("REMOTE_ADDR")
        try:
            AuthAuditLog.objects.create(user=user if user and user.is_authenticated else None, event="request_received", ip_address=ip)
        except Exception:
            # Avoid breaking requests if DB not ready during startup
            pass
