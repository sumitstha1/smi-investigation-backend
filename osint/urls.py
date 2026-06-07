from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import OSINTResultViewSet

router = DefaultRouter()
router.register(r"", OSINTResultViewSet, basename="osint-results")

urlpatterns = [
    path("", include(router.urls)),
]
