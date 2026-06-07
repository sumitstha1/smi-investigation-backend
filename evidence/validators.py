import os
import re
from pathlib import Path
from django.core.exceptions import ValidationError


# Magic numbers (file signatures) for common file types
MAGIC_NUMBERS = {
    # Images
    b'\xff\xd8\xff': 'image/jpeg',
    b'\x89PNG\r\n\x1a\n': 'image/png',
    b'RIFF': 'image/webp',
    b'GIF87a': 'image/gif',
    b'GIF89a': 'image/gif',
    # Videos
    b'\x00\x00\x00': 'video/mp4',  # Simplified check, needs more specific validation
    b'\x00\x00\x00\x20ftypisom': 'video/mp4',
    b'\x00\x00\x00\x1cftypmp42': 'video/mp4',
    b'\x00\x00\x00\x18ftypmp42': 'video/mp4',
    b'\x00\x00\x00\x14ftypisom': 'video/mp4',
    # PDF
    b'%PDF': 'application/pdf',
    # Text
    b'': 'text/plain',  # Empty file will be caught by size check
    # JSON
    b'{': 'application/json',
    b'[': 'application/json',
}


def sanitize_filename(filename):
    """Sanitize filename to prevent path traversal and remove special characters."""
    if not filename:
        return "upload"
    
    # Remove path traversal attempts
    filename = os.path.basename(filename)
    
    # Remove null bytes
    filename = filename.replace('\x00', '')
    
    # Remove control characters
    filename = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', filename)
    
    # Remove dangerous characters (keep safe ones)
    filename = re.sub(r'[<>:"|?*\x00-\x1f]', '', filename)
    
    # Limit length
    if len(filename) > 255:
        name, ext = os.path.splitext(filename)
        filename = name[:255 - len(ext)] + ext
    
    # If filename is empty after sanitization, use default
    if not filename or filename.startswith('.') or filename.startswith('-'):
        return "upload"
    
    return filename


def validate_magic_number(file_obj, declared_mime_type):
    """Validate file signature matches declared MIME type."""
    try:
        # Read first 12 bytes for magic number check
        file_obj.seek(0)
        header = file_obj.read(12)
        file_obj.seek(0)
        
        if not header:
            raise ValidationError("File is empty")
        
        # Check against known magic numbers
        for magic, expected_mime in MAGIC_NUMBERS.items():
            if header.startswith(magic):
                if declared_mime_type != expected_mime:
                    raise ValidationError(
                        f"File signature indicates {expected_mime} but declared as {declared_mime_type}"
                    )
                return True
        
        # If no magic number match, allow text/plain and application/json
        if declared_mime_type in ('text/plain', 'application/json'):
            return True
        
        # Unknown file type
        raise ValidationError("File signature does not match declared type")
        
    except Exception as e:
        if isinstance(e, ValidationError):
            raise
        raise ValidationError("Failed to validate file signature")


def validate_file_content(file_obj):
    """Scan file content for embedded scripts or suspicious patterns."""
    try:
        file_obj.seek(0)
        content = file_obj.read(8192)  # Read first 8KB for quick scan
        file_obj.seek(0)
        
        # Check for script tags in files that shouldn't have them
        suspicious_patterns = [
            b'<script',
            b'javascript:',
            b'data:text/html',
            b'vbscript:',
            b'onload=',
            b'onerror=',
        ]
        
        content_lower = content.lower()
        for pattern in suspicious_patterns:
            if pattern in content_lower:
                raise ValidationError("File contains suspicious script patterns")
        
        return True
        
    except Exception as e:
        if isinstance(e, ValidationError):
            raise
        # If content can't be read, don't block upload but log warning
        return True


def validate_file_size(file_obj, max_size=200 * 1024 * 1024):
    """Validate file size is within limits."""
    if file_obj.size <= 0:
        raise ValidationError("File is empty")
    if file_obj.size > max_size:
        raise ValidationError(f"File too large (max {max_size // (1024*1024)}MB)")
    return True
