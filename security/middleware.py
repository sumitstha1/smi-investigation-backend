from django.utils.deprecation import MiddlewareMixin
import re


class SecurityHeadersMiddleware(MiddlewareMixin):
    """Add security headers to all responses."""
    
    def process_response(self, request, response):
        # Content-Security-Policy
        response['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )
        
        # X-Content-Type-Options
        response['X-Content-Type-Options'] = 'nosniff'
        
        # Permissions-Policy
        response['Permissions-Policy'] = (
            "geolocation=(), "
            "microphone=(), "
            "camera=(), "
            "payment=(), "
            "usb=(), "
            "magnetometer=(), "
            "gyroscope=(), "
            "accelerometer=()"
        )
        
        # Referrer-Policy
        response['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        # X-XSS-Protection
        response['X-XSS-Protection'] = '1; mode=block'
        
        return response


class RateLimitHeadersMiddleware(MiddlewareMixin):
    """Add rate limit headers to throttled responses."""
    
    def process_response(self, request, response):
        if hasattr(response, 'throttle_wait'):
            response['X-RateLimit-Limit'] = str(getattr(response, 'throttle_limit', ''))
            response['X-RateLimit-Remaining'] = str(getattr(response, 'throttle_remaining', ''))
            response['X-RateLimit-Reset'] = str(getattr(response, 'throttle_reset', ''))
        return response


class InputSanitizationMiddleware(MiddlewareMixin):
    """Sanitize input data to prevent injection attacks."""
    
    def process_request(self, request):
        """Sanitize request data before processing."""
        # Sanitize GET parameters
        if hasattr(request, 'GET') and request.GET:
            request.GET = self._sanitize_dict(request.GET)
        
        # Sanitize POST data (for non-file uploads)
        if hasattr(request, 'POST') and request.POST:
            request.POST = self._sanitize_dict(request.POST)
        
        # Sanitize request body for JSON data
        if hasattr(request, 'body') and request.body:
            # Only sanitize if content type is JSON
            content_type = request.content_type or ''
            if 'application/json' in content_type:
                try:
                    import json
                    body_str = request.body.decode('utf-8')
                    body_dict = json.loads(body_str)
                    sanitized_dict = self._sanitize_dict(body_dict)
                    request._body = json.dumps(sanitized_dict).encode('utf-8')
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
        
        return None
    
    def _sanitize_dict(self, data):
        """Recursively sanitize dictionary values."""
        if not isinstance(data, dict):
            return data
        
        sanitized = {}
        for key, value in data.items():
            if isinstance(value, str):
                sanitized[key] = self._sanitize_string(value)
            elif isinstance(value, dict):
                sanitized[key] = self._sanitize_dict(value)
            elif isinstance(value, list):
                sanitized[key] = self._sanitize_list(value)
            else:
                sanitized[key] = value
        
        return sanitized
    
    def _sanitize_list(self, data):
        """Recursively sanitize list values."""
        if not isinstance(data, list):
            return data
        
        sanitized = []
        for item in data:
            if isinstance(item, str):
                sanitized.append(self._sanitize_string(item))
            elif isinstance(item, dict):
                sanitized.append(self._sanitize_dict(item))
            elif isinstance(item, list):
                sanitized.append(self._sanitize_list(item))
            else:
                sanitized.append(item)
        
        return sanitized
    
    def _sanitize_string(self, value):
        """Sanitize string to prevent injection attacks."""
        if not isinstance(value, str):
            return value
        
        # Remove null bytes
        value = value.replace('\x00', '')
        
        # Remove potential SQL injection patterns
        sql_patterns = [
            r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|EXEC|ALTER|CREATE|TRUNCATE)\b",
            r"(?i)\b(OR|AND)\s+\d+\s*=\s*\d+",
            r"(?i)\b(OR|AND)\s+['\"][\w\s]+['\"]\s*=\s*['\"][\w\s]+['\"]",
            r"(?i)\-\-",
            r"(?i);",
            r"(?i)\b(WAITFOR|DELAY)\b",
        ]
        
        for pattern in sql_patterns:
            value = re.sub(pattern, '', value)
        
        # Remove potential XSS patterns
        xss_patterns = [
            r'<script[^>]*>.*?</script>',
            r'javascript:',
            r'on\w+\s*=',
            r'<iframe[^>]*>.*?</iframe>',
            r'<object[^>]*>.*?</object>',
            r'<embed[^>]*>.*?</embed>',
        ]
        
        for pattern in xss_patterns:
            value = re.sub(pattern, '', value, flags=re.IGNORECASE | re.DOTALL)
        
        return value


class RequestSizeLimitMiddleware(MiddlewareMixin):
    """Limit request size to prevent DoS attacks."""
    
    def __init__(self, get_response):
        super().__init__(get_response)
        self.max_request_size = 10 * 1024 * 1024  # 10MB default
    
    def process_request(self, request):
        """Check request size before processing."""
        content_length = request.META.get('CONTENT_LENGTH')
        if content_length:
            try:
                content_length = int(content_length)
                if content_length > self.max_request_size:
                    from django.http import HttpResponse
                    return HttpResponse(
                        "Request too large",
                        status=413
                    )
            except ValueError:
                pass
        return None
