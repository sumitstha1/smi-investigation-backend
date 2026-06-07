from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import CaseReportViewSet

router = DefaultRouter()
router.register(r"", CaseReportViewSet, basename="reports")

urlpatterns = [
    path("", include(router.urls)),
]
