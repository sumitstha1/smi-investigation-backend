from django.core.files.base import ContentFile
from django.db import transaction

from cases.models import CaseAuditLog
from evidence.models import EvidenceAuditLog
from timeline.services import record_report_generated

from .models import CaseReport
from .pdf import build_pdf_bytes, compute_sha256


def _case_summary(case):
    return {
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "category": case.category,
        "priority": case.priority,
        "status": case.status,
        "created_at": case.created_at.isoformat() if case.created_at else None,
        "created_by_id": case.created_by_id,
    }


def _evidence_snapshot(case):
    items = []
    for evidence in case.evidence_items.select_related("uploaded_by").prefetch_related("hash_records", "audit_logs"):
        items.append(
            {
                "id": evidence.id,
                "title": evidence.title,
                "evidence_type": evidence.evidence_type,
                "source_platform": evidence.source_platform,
                "file_name": evidence.file_name,
                "file_size": evidence.file_size,
                "mime_type": evidence.mime_type,
                "uploaded_by_id": evidence.uploaded_by_id,
                "created_at": evidence.created_at.isoformat() if evidence.created_at else None,
                "hashes": [
                    {
                        "algorithm": record.algorithm,
                        "hex_value": record.hex_value,
                        "created_at": record.created_at.isoformat() if record.created_at else None,
                    }
                    for record in evidence.hash_records.all().order_by("created_at")
                ],
                "audit": [
                    {
                        "action": audit.action,
                        "user_id": audit.user_id,
                        "ip_address": audit.ip_address,
                        "timestamp": audit.timestamp.isoformat() if audit.timestamp else None,
                    }
                    for audit in evidence.audit_logs.all().order_by("timestamp")
                ],
            }
        )
    return items


def _timeline_snapshot(case):
    return [
        {
            "id": event.id,
            "event_type": event.event_type,
            "title": event.title,
            "details": event.details,
            "source": event.source,
            "user_id": event.user_id,
            "evidence_id": event.evidence_id,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        }
        for event in case.timeline_events.select_related("user", "evidence").all().order_by("timestamp")
    ]


def _chain_of_custody_snapshot(case):
    custody = []
    for audit in CaseAuditLog.objects.filter(case=case).select_related("user").order_by("timestamp"):
        custody.append(
            {
                "scope": "case",
                "event": audit.event,
                "user_id": audit.user_id,
                "details": audit.details or {},
                "timestamp": audit.timestamp.isoformat() if audit.timestamp else None,
            }
        )
    for evidence in case.evidence_items.prefetch_related("audit_logs"):
        for audit in evidence.audit_logs.all().order_by("timestamp"):
            custody.append(
                {
                    "scope": "evidence",
                    "evidence_id": evidence.id,
                    "event": audit.action,
                    "user_id": audit.user_id,
                    "ip_address": audit.ip_address,
                    "details": audit.details or {},
                    "timestamp": audit.timestamp.isoformat() if audit.timestamp else None,
                }
            )
    custody.sort(key=lambda item: item.get("timestamp") or "")
    return custody


def _lines_from_report(case, report_data):
    lines = []
    lines.append("SOCIAL MEDIA EVIDENCE COLLECTOR - FORENSIC REPORT")
    lines.append("")
    lines.append("CASE SUMMARY")
    for key, value in report_data["case_summary"].items():
        lines.append(f"{key}: {value}")
    lines.append("")
    lines.append("EVIDENCE LIST")
    for evidence in report_data["evidence_list"]:
        lines.append(f"Evidence {evidence['id']}: {evidence['title']} ({evidence['evidence_type']})")
        lines.append(f"  file: {evidence['file_name']} | size: {evidence['file_size']} | mime: {evidence['mime_type']}")
        lines.append(f"  source: {evidence['source_platform']} | uploaded_by: {evidence['uploaded_by_id']} | at: {evidence['created_at']}")
        for hash_record in evidence["hashes"]:
            lines.append(f"  hash {hash_record['algorithm']}: {hash_record['hex_value']}")
        lines.append("")
    lines.append("HASH MANIFEST")
    for evidence in report_data["evidence_list"]:
        for hash_record in evidence["hashes"]:
            lines.append(f"{evidence['id']} | {evidence['title']} | {hash_record['algorithm']} | {hash_record['hex_value']}")
    lines.append("")
    lines.append("CHAIN OF CUSTODY")
    for item in report_data["chain_of_custody"]:
        scope = item.get("scope")
        ref = item.get("evidence_id") or "case"
        lines.append(f"{item.get('timestamp')} | {scope} | {ref} | {item.get('event')} | user={item.get('user_id')} | ip={item.get('ip_address', '')}")
    lines.append("")
    lines.append("TIMELINE")
    for event in report_data["timeline"]:
        lines.append(f"{event['timestamp']} | {event['event_type']} | {event['title']} | evidence={event.get('evidence_id')} | user={event.get('user_id')}")
    return lines


@transaction.atomic
def generate_case_report(case, user=None):
    report_data = {
        "case_summary": _case_summary(case),
        "evidence_list": _evidence_snapshot(case),
        "chain_of_custody": _chain_of_custody_snapshot(case),
        "timeline": _timeline_snapshot(case),
    }
    pdf_bytes = build_pdf_bytes(_lines_from_report(case, report_data))
    file_name = f"{case.case_number}-forensic-report.pdf"
    report_sha256 = compute_sha256(pdf_bytes)
    report = CaseReport.objects.create(
        case=case,
        generated_by=user,
        title=f"Forensic report for {case.case_number}",
        pdf_file=ContentFile(pdf_bytes, name=file_name),
        file_name=file_name,
        file_size=len(pdf_bytes),
        report_sha256=report_sha256,
        report_data=report_data,
    )
    record_report_generated(case=case, user=user, details={"report_id": report.id, "sha256": report_sha256})
    return report
