from django.conf import settings
from django.http import JsonResponse


def health_check(request):
    return JsonResponse(
        {
            "status": "ok",
            "service": "backend",
            "environment": "development" if settings.DEBUG else "production",
        }
    )