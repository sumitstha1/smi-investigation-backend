from rest_framework.throttling import ScopedRateThrottle


class AdminBypassRateThrottle(ScopedRateThrottle):
    """Rate throttle that bypasses limits for admin users."""
    
    def allow_request(self, request, view):
        if request.user and request.user.is_authenticated and request.user.role == "admin":
            return True
        return super().allow_request(request, view)


class SensitiveOperationRateThrottle(ScopedRateThrottle):
    """Stricter rate limiting for sensitive operations like evidence upload and OSINT runs."""
    
    def get_cache_key(self, request, view):
        if request.user and request.user.is_authenticated:
            ident = request.user.id
        else:
            ident = self.get_ident(request)
        return f"{self.scope}_{ident}"


class BurstRateThrottle(ScopedRateThrottle):
    """Rate throttle for burst operations with short-term limits."""
    
    def parse_rate(self, rate):
        """Parse rate string like '10/min' or '5/10sec'."""
        if rate is None:
            return (None, None)
        try:
            # Support custom burst rates like '5/10sec'
            if '/sec' in rate:
                num, period = rate.split('/')
                num = int(num)
                if period.startswith('sec'):
                    return (num, num)
                elif period.endswith('sec'):
                    seconds = int(period[:-3])
                    return (num, seconds)
        except (ValueError, AttributeError):
            pass
        # Fall back to default parsing
        return super().parse_rate(rate)
