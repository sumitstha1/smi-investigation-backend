import hashlib
import hmac
from django.conf import settings


def generate_device_fingerprint(request):
    """Generate a device fingerprint from request data."""
    user_agent = request.META.get('HTTP_USER_AGENT', '')
    accept_language = request.META.get('HTTP_ACCEPT_LANGUAGE', '')
    accept_encoding = request.META.get('HTTP_ACCEPT_ENCODING', '')
    
    # Create fingerprint from user agent and accept headers
    fingerprint_data = f"{user_agent}|{accept_language}|{accept_encoding}"
    
    # Use HMAC with secret key for additional security
    secret = settings.SECRET_KEY.encode()
    fingerprint = hmac.new(secret, fingerprint_data.encode(), hashlib.sha256).hexdigest()
    
    return fingerprint


def get_client_ip(request):
    """Get client IP address, accounting for proxies."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0].strip()
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip


def create_user_session(user, refresh_token_jti, request):
    """Create a new user session for JWT tracking."""
    from .models import UserSession
    
    ip_address = get_client_ip(request)
    user_agent = request.META.get('HTTP_USER_AGENT', '')
    device_fingerprint = generate_device_fingerprint(request)
    
    session = UserSession.objects.create(
        user=user,
        refresh_token_jti=refresh_token_jti,
        ip_address=ip_address,
        user_agent=user_agent,
        device_fingerprint=device_fingerprint,
    )
    
    return session


def validate_user_session(refresh_token_jti, request):
    """Validate a user session for token refresh."""
    from .models import UserSession
    
    try:
        session = UserSession.objects.get(refresh_token_jti=refresh_token_jti)
        
        # Check if session is revoked
        if not session.is_valid():
            return False, "Session has been revoked"
        
        # Check IP binding (optional, can be disabled via settings)
        if getattr(settings, 'JWT_IP_BINDING', False):
            current_ip = get_client_ip(request)
            if session.ip_address != current_ip:
                session.revoke(reason="IP address mismatch")
                return False, "IP address mismatch"
        
        # Check device fingerprint (optional, can be disabled via settings)
        if getattr(settings, 'JWT_DEVICE_BINDING', True):
            current_fingerprint = generate_device_fingerprint(request)
            if session.device_fingerprint != current_fingerprint:
                session.revoke(reason="Device fingerprint mismatch")
                return False, "Device fingerprint mismatch"
        
        # Update last used timestamp
        session.save()
        
        return True, session
        
    except UserSession.DoesNotExist:
        return False, "Session not found"


def revoke_user_sessions(user, reason="User requested"):
    """Revoke all sessions for a user."""
    from .models import UserSession
    
    sessions = UserSession.objects.filter(user=user, is_revoked=False)
    for session in sessions:
        session.revoke(reason=reason)
    
    return sessions.count()


def revoke_other_sessions(user, current_session_jti, reason="Security"):
    """Revoke all sessions except the current one."""
    from .models import UserSession
    
    sessions = UserSession.objects.filter(
        user=user,
        is_revoked=False
    ).exclude(refresh_token_jti=current_session_jti)
    
    for session in sessions:
        session.revoke(reason=reason)
    
    return sessions.count()
