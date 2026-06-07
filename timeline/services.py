from django.utils import timezone

from .models import TimelineEvent


def create_timeline_event(*, case, event_type, title, evidence=None, user=None, details=None, source="system"):
    return TimelineEvent.objects.create(
        case=case,
        evidence=evidence,
        user=user,
        event_type=event_type,
        title=title,
        details=details or {},
        source=source,
        timestamp=timezone.now(),
    )


def record_case_created(case, user=None):
    return create_timeline_event(
        case=case,
        event_type=TimelineEvent.EventType.CASE_CREATED,
        title=f"Case {case.case_number} created",
        user=user,
        details={"case_number": case.case_number},
    )


def record_evidence_uploaded(*, case, evidence, user=None):
    return create_timeline_event(
        case=case,
        event_type=TimelineEvent.EventType.EVIDENCE_UPLOADED,
        title=f"Evidence uploaded: {evidence.title}",
        evidence=evidence,
        user=user,
        details={"evidence_id": evidence.id, "file_name": evidence.file_name},
    )


def record_evidence_verified(*, case, evidence, user=None, details=None):
    payload = {"evidence_id": evidence.id}
    if details:
        payload.update(details)
    return create_timeline_event(
        case=case,
        event_type=TimelineEvent.EventType.EVIDENCE_VERIFIED,
        title=f"Evidence verified: {evidence.title}",
        evidence=evidence,
        user=user,
        details=payload,
    )


def record_report_generated(*, case, user=None, details=None):
    return create_timeline_event(
        case=case,
        event_type=TimelineEvent.EventType.REPORT_GENERATED,
        title=f"Report generated for {case.case_number}",
        user=user,
        details=details or {},
    )