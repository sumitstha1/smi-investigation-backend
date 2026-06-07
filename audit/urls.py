from django.urls import path, include
from rest_framework.routers import DefaultRouter

from .views import AuditIntegrityViewSet

router = DefaultRouter()
router.register(r"integrity", AuditIntegrityViewSet, basename="audit-integrity")

urlpatterns = [
    path("api/audit/", include(router.urls)),
]
