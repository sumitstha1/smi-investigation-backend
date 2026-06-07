import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

app = Celery("social_media_evidence_collector")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()