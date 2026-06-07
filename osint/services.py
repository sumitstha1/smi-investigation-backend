import os
import shlex
import subprocess
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ValidationError

from .models import OSINTResult


def _truncate_text(value, max_bytes):
    if value is None:
        return "", False
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _command_parts(template, replacements):
    if not template:
        return None
    command = template.format(**replacements)
    return shlex.split(command, posix=os.name != "nt")


def _command_for(tool, target_value, file_path=None):
    if tool == OSINTResult.Tool.SHERLOCK:
        template = getattr(settings, "OSINT_SHERLOCK_COMMAND", "")
        replacements = {"target": target_value, "username": target_value, "file_path": file_path or "", "case_id": ""}
        return _command_parts(template, replacements)
    if tool == OSINTResult.Tool.REVERSE_IMAGE:
        template = getattr(settings, "OSINT_REVERSE_IMAGE_COMMAND", "")
        replacements = {"target": target_value, "username": target_value, "file_path": file_path or "", "case_id": ""}
        parts = _command_parts(template, replacements)
        if parts and file_path and file_path not in " ".join(parts):
            parts = [*parts, file_path]
        return parts
    raise ValidationError({"tool": "Unsupported OSINT tool"})


def run_osint_scan(*, case, tool, target_kind, target_value, created_by=None, evidence=None):
    if target_kind == OSINTResult.TargetKind.IMAGE and evidence is None:
        raise ValidationError({"evidence": "Evidence is required for reverse image lookups"})

    if target_kind == OSINTResult.TargetKind.USERNAME and not target_value:
        raise ValidationError({"target_value": "Username is required"})

    if target_kind == OSINTResult.TargetKind.IMAGE and not evidence.file:
        raise ValidationError({"evidence": "Evidence file is missing"})

    file_path = evidence.file.path if evidence is not None else None
    command_parts = _command_for(tool, target_value, file_path=file_path)

    if not command_parts:
        result = OSINTResult.objects.create(
            case=case,
            evidence=evidence,
            created_by=created_by,
            tool=tool,
            target_kind=target_kind,
            target_value=target_value,
            command_line="",
            status=OSINTResult.Status.DISABLED,
            stdout="",
            stderr="OSINT command is not configured",
            exit_code=None,
            result_data={"configured": False},
        )
        return result

    command_line = " ".join(command_parts)
    try:
        completed = subprocess.run(
            command_parts,
            capture_output=True,
            text=True,
            timeout=getattr(settings, "OSINT_TOOL_TIMEOUT", 180),
            cwd=str(Path(settings.BASE_DIR)) if hasattr(settings, "BASE_DIR") else None,
        )
        stdout, stdout_truncated = _truncate_text(completed.stdout or "", getattr(settings, "OSINT_OUTPUT_MAX_BYTES", 65536))
        stderr, stderr_truncated = _truncate_text(completed.stderr or "", getattr(settings, "OSINT_OUTPUT_MAX_BYTES", 65536))
        status = OSINTResult.Status.SUCCESS if completed.returncode == 0 else OSINTResult.Status.FAILED
        result_data = {
            "configured": True,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "returncode": completed.returncode,
            "tool": tool,
            "target_kind": target_kind,
            "target_value": target_value,
        }
        return OSINTResult.objects.create(
            case=case,
            evidence=evidence,
            created_by=created_by,
            tool=tool,
            target_kind=target_kind,
            target_value=target_value,
            command_line=command_line,
            status=status,
            stdout=stdout,
            stderr=stderr,
            exit_code=completed.returncode,
            result_data=result_data,
        )
    except subprocess.TimeoutExpired as exc:
        stdout, stdout_truncated = _truncate_text(getattr(exc, "stdout", "") or "", getattr(settings, "OSINT_OUTPUT_MAX_BYTES", 65536))
        stderr, stderr_truncated = _truncate_text(getattr(exc, "stderr", "") or "", getattr(settings, "OSINT_OUTPUT_MAX_BYTES", 65536))
        return OSINTResult.objects.create(
            case=case,
            evidence=evidence,
            created_by=created_by,
            tool=tool,
            target_kind=target_kind,
            target_value=target_value,
            command_line=command_line,
            status=OSINTResult.Status.FAILED,
            stdout=stdout,
            stderr=stderr or "OSINT command timed out",
            exit_code=None,
            result_data={
                "configured": True,
                "timeout": True,
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
                "tool": tool,
                "target_kind": target_kind,
                "target_value": target_value,
            },
        )
