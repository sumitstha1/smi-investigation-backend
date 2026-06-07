from django.contrib import admin

from .models import TimelineEvent


@admin.register(TimelineEvent)
class TimelineEventAdmin(admin.ModelAdmin):
    list_display = ("case", "event_type", "user", "source", "timestamp")
    readonly_fields = ("case", "evidence", "user", "event_type", "title", "details", "source", "timestamp")
    search_fields = ("title", "event_type", "source")