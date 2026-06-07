from django.conf import settings


def evidence_storage_configuration():
    """Return storage integration settings for S3-compatible backends.

    Actual storage backend wiring can be added via django-storages or a custom backend.
    This helper centralizes configuration expectations for current phase.
    """

    return {
        "endpoint": settings.AWS_S3_ENDPOINT,
        "bucket": settings.AWS_STORAGE_BUCKET_NAME,
        "access_key_id": settings.AWS_ACCESS_KEY_ID,
        "has_secret": bool(settings.AWS_SECRET_ACCESS_KEY),
    }
