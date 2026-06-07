import hashlib
import json
from typing import Dict, List, Tuple

from accounts.models import AuthAuditLog
from cases.models import CaseAuditLog
from evidence.models import EvidenceAuditLog


def verify_auth_audit_log_integrity(log: AuthAuditLog) -> Tuple[bool, str]:
    """Verify the integrity of an AuthAuditLog entry."""
    hash_data = {
        "user_id": log.user_id,
        "event": log.event,
        "ip_address": str(log.ip_address) if log.ip_address else None,
        "user_agent": log.user_agent,
        "timestamp": log.timestamp.isoformat() if log.timestamp else None,
    }
    computed_hash = hashlib.sha256(json.dumps(hash_data, sort_keys=True).encode()).hexdigest()
    
    if computed_hash == log.entry_hash:
        return True, "Hash matches"
    else:
        return False, f"Hash mismatch: expected {log.entry_hash}, computed {computed_hash}"


def verify_case_audit_log_integrity(log: CaseAuditLog) -> Tuple[bool, str]:
    """Verify the integrity of a CaseAuditLog entry."""
    hash_data = {
        "case_id": log.case_id,
        "user_id": log.user_id,
        "event": log.event,
        "details": log.details,
        "timestamp": log.timestamp.isoformat() if log.timestamp else None,
    }
    computed_hash = hashlib.sha256(json.dumps(hash_data, sort_keys=True).encode()).hexdigest()
    
    if computed_hash == log.entry_hash:
        return True, "Hash matches"
    else:
        return False, f"Hash mismatch: expected {log.entry_hash}, computed {computed_hash}"


def verify_evidence_audit_log_integrity(log: EvidenceAuditLog) -> Tuple[bool, str]:
    """Verify the integrity of an EvidenceAuditLog entry."""
    hash_data = {
        "evidence_id": log.evidence_id,
        "user_id": log.user_id,
        "action": log.action,
        "ip_address": log.ip_address,
        "details": log.details,
        "timestamp": log.timestamp.isoformat() if log.timestamp else None,
    }
    computed_hash = hashlib.sha256(json.dumps(hash_data, sort_keys=True).encode()).hexdigest()
    
    if computed_hash == log.entry_hash:
        return True, "Hash matches"
    else:
        return False, f"Hash mismatch: expected {log.entry_hash}, computed {computed_hash}"


def verify_all_audit_logs() -> Dict[str, List[Dict]]:
    """Verify integrity of all audit logs in the system."""
    results = {
        "auth_audit_logs": [],
        "case_audit_logs": [],
        "evidence_audit_logs": [],
    }
    
    # Verify AuthAuditLog entries
    for log in AuthAuditLog.objects.all():
        is_valid, message = verify_auth_audit_log_integrity(log)
        results["auth_audit_logs"].append({
            "id": log.id,
            "is_valid": is_valid,
            "message": message,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        })
    
    # Verify CaseAuditLog entries
    for log in CaseAuditLog.objects.all():
        is_valid, message = verify_case_audit_log_integrity(log)
        results["case_audit_logs"].append({
            "id": log.id,
            "is_valid": is_valid,
            "message": message,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        })
    
    # Verify EvidenceAuditLog entries
    for log in EvidenceAuditLog.objects.all():
        is_valid, message = verify_evidence_audit_log_integrity(log)
        results["evidence_audit_logs"].append({
            "id": log.id,
            "is_valid": is_valid,
            "message": message,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        })
    
    return results


def get_tampered_audit_logs() -> Dict[str, List[int]]:
    """Get IDs of all audit logs that have been tampered with."""
    tampered = {
        "auth_audit_logs": [],
        "case_audit_logs": [],
        "evidence_audit_logs": [],
    }
    
    # Check AuthAuditLog entries
    for log in AuthAuditLog.objects.all():
        is_valid, _ = verify_auth_audit_log_integrity(log)
        if not is_valid:
            tampered["auth_audit_logs"].append(log.id)
    
    # Check CaseAuditLog entries
    for log in CaseAuditLog.objects.all():
        is_valid, _ = verify_case_audit_log_integrity(log)
        if not is_valid:
            tampered["case_audit_logs"].append(log.id)
    
    # Check EvidenceAuditLog entries
    for log in EvidenceAuditLog.objects.all():
        is_valid, _ = verify_evidence_audit_log_integrity(log)
        if not is_valid:
            tampered["evidence_audit_logs"].append(log.id)
    
    return tampered
