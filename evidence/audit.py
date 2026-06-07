import json
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path
from urllib import request as urllib_request

from django.conf import settings
from django.utils import timezone

from .models import EvidenceAuditLog


def _worm_root_path(root=None):
    resolved = root if root is not None else getattr(settings, "AUDIT_WORM_ROOT", "")
    if not resolved:
        return None
    return Path(resolved)


def _worm_retention_days():
    return int(getattr(settings, "AUDIT_WORM_RETENTION_DAYS", 0) or 0)


def list_worm_records(root=None):
    """Return metadata for JSONL records currently stored in the WORM spool."""
    base = _worm_root_path(root)
    if base is None or not base.exists():
        return []

    records = []
    for path in sorted(base.rglob("*.jsonl")):
        stat = path.stat()
        records.append(
            {
                "path": path,
                "relative_path": path.relative_to(base).as_posix(),
                "size": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=dt_timezone.utc),
            }
        )
    return records


def classify_worm_records(root=None, retention_days=None, now=None):
    """Split WORM records into active and export-eligible sets without deleting anything."""
    records = list_worm_records(root=root)
    retention_days = _worm_retention_days() if retention_days is None else int(retention_days or 0)
    cutoff = None
    if retention_days > 0:
        current_time = now or datetime.now(dt_timezone.utc)
        cutoff = current_time - timedelta(days=retention_days)

    active = []
    export_eligible = []
    for record in records:
        if cutoff is not None and record["modified_at"] < cutoff:
            export_eligible.append(record)
        else:
            active.append(record)

    return {
        "retention_days": retention_days,
        "cutoff": cutoff,
        "active": active,
        "export_eligible": export_eligible,
    }


def export_worm_audit_bundle(root=None, destination=None, retention_days=None, include_all=False):
    """Create a forensic export bundle for the WORM spool without mutating source records."""
    base = _worm_root_path(root)
    if base is None or not base.exists():
        raise FileNotFoundError("WORM audit spool is not configured")

    classification = classify_worm_records(root=base, retention_days=retention_days)
    records = classification["active"] + classification["export_eligible"] if include_all else classification["export_eligible"]

    export_dir = Path(destination) if destination else base / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    bundle_name = f"worm-audit-export-{datetime.now(dt_timezone.utc).strftime('%Y%m%d%H%M%S%f')}.zip"
    bundle_path = export_dir / bundle_name

    manifest = {
        "generated_at": datetime.now(dt_timezone.utc).isoformat(),
        "source_root": str(base),
        "retention_days": classification["retention_days"],
        "cutoff": classification["cutoff"].isoformat() if classification["cutoff"] else None,
        "include_all": include_all,
        "record_count": len(records),
        "records": [
            {
                "relative_path": record["relative_path"],
                "size": record["size"],
                "modified_at": record["modified_at"].isoformat(),
            }
            for record in records
        ],
    }

    with zipfile.ZipFile(bundle_path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
        archive.writestr(
            "retention_policy.json",
            json.dumps(
                {
                    "append_only": True,
                    "deletion_allowed": False,
                    "retention_days": classification["retention_days"],
                },
                indent=2,
                sort_keys=True,
            ).encode("utf-8"),
        )
        for record in records:
            archive.write(record["path"], arcname=record["relative_path"])

    return bundle_path


def _get_ip_from_request(request):
    # Respect X-Forwarded-For when behind proxies
    xff = request.META.get("HTTP_X_FORWARDED_FOR")
    if xff:
        # X-Forwarded-For may contain comma-separated list
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")


def log_evidence_action(request, evidence, action, details=None, user=None):
    """Create an immutable EvidenceAuditLog entry.

    request: Django request (may be None)
    evidence: Evidence instance
    action: string from EvidenceAuditLog.Action
    details: optional dict
    user: optional user override
    """
    try:
        ip = _get_ip_from_request(request) if request is not None else ""
        log_entry = EvidenceAuditLog.objects.create(
            evidence=evidence,
            user=(user if user is not None else (request.user if request and hasattr(request, "user") and request.user.is_authenticated else None)),
            action=action,
            ip_address=ip,
            details=(details or {}),
            timestamp=timezone.now(),
        )
        _ship_audit_record(log_entry)
    except Exception:
        # Never raise from logging to avoid breaking primary operations
        return None


def _ship_audit_record(log_entry):
    payload = {
        "id": log_entry.id,
        "evidence_id": log_entry.evidence_id,
        "user_id": log_entry.user_id,
        "action": log_entry.action,
        "ip_address": log_entry.ip_address,
        "details": log_entry.details,
        "timestamp": log_entry.timestamp.astimezone(dt_timezone.utc).isoformat(),
    }

    worm_root = getattr(settings, "AUDIT_WORM_ROOT", "")
    if worm_root:
        root = Path(worm_root)
        root.mkdir(parents=True, exist_ok=True)
        day_dir = root / log_entry.timestamp.strftime("%Y-%m-%d")
        day_dir.mkdir(parents=True, exist_ok=True)
        file_name = f"{log_entry.timestamp.strftime('%H%M%S%f')}-{log_entry.evidence_id}-{log_entry.action}-{uuid.uuid4().hex}.jsonl"
        target = day_dir / file_name
        data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(target, flags, 0o600), "wb") as handle:
            handle.write(data)

    ship_url = getattr(settings, "AUDIT_SHIP_URL", "")
    if ship_url:
        data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        req = urllib_request.Request(ship_url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib_request.urlopen(req, timeout=getattr(settings, "AUDIT_SHIP_TIMEOUT", 5)):
            pass
