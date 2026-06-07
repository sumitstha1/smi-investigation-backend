from django.contrib.auth import get_user_model
from django.conf import settings
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import ensure_csrf_cookie
from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.serializers import (
    TokenObtainPairSerializer,
    TokenRefreshSerializer,
)
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import RegisterSerializer, UserSerializer
from .models import AuthAuditLog
from .services import create_user_session, validate_user_session


User = get_user_model()


class RegisterView(generics.CreateAPIView):
    queryset = User.objects.all()
    permission_classes = [permissions.AllowAny]
    serializer_class = RegisterSerializer
    throttle_scope = "auth"

    def perform_create(self, serializer):
        user = serializer.save()
        # Log registration event
        AuthAuditLog.objects.create(user=user, event="user_registered")


class MeView(generics.RetrieveAPIView):
    serializer_class = UserSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        # Log access
        request = self.request
        AuthAuditLog.objects.create(user=request.user, event="me_viewed")
        return request.user


@method_decorator(ensure_csrf_cookie, name="dispatch")
class EnsureCSRFView(APIView):
    """Simple view to ensure the CSRF cookie is set on the client."""

    permission_classes = [permissions.AllowAny]

    def get(self, request, *args, **kwargs):
        return Response({"detail": "CSRF cookie set"})


class CookieTokenObtainPairView(TokenObtainPairView):
    """Obtain access + refresh tokens; set refresh token as HttpOnly cookie."""

    serializer_class = TokenObtainPairSerializer
    throttle_scope = "auth"

    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        access = data.get("access")
        refresh = data.get("refresh")

        # Get user from serializer
        user = getattr(serializer, "user", None)

        # Audit
        try:
            AuthAuditLog.objects.create(user=user, event="token_obtained")
        except Exception:
            pass

        # Create user session for tracking
        if user and refresh:
            try:
                token = RefreshToken(refresh)
                jti = token.payload.get('jti')
                create_user_session(user, jti, request)
            except Exception:
                pass

        response = Response({"access": access}, status=status.HTTP_200_OK)
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"
        response["Vary"] = "Cookie"

        if refresh:
            secure = not settings.DEBUG
            response.set_cookie(
                key="refresh",
                value=refresh,
                httponly=True,
                secure=secure,
                samesite="Strict",
                path="/",
                max_age=int(settings.SIMPLE_JWT.get("REFRESH_TOKEN_LIFETIME", 7).total_seconds()) if hasattr(settings.SIMPLE_JWT.get("REFRESH_TOKEN_LIFETIME"), "total_seconds") else None,
            )

        return response


class CookieTokenRefreshView(APIView):
    """Refresh access token using refresh token from cookie or POST body."""

    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def post(self, request, *args, **kwargs):
        refresh_token = request.COOKIES.get("refresh")
        if request.data.get("refresh"):
            return Response({"detail": "Refresh token must be provided via secure cookie"}, status=status.HTTP_400_BAD_REQUEST)
        
        # Validate session before refreshing token
        if refresh_token:
            try:
                token = RefreshToken(refresh_token)
                jti = token.payload.get('jti')
                is_valid, result = validate_user_session(jti, request)
                if not is_valid:
                    # Session is invalid, revoke the token
                    try:
                        token.blacklist()
                    except Exception:
                        pass
                    return Response({"detail": result}, status=status.HTTP_401_UNAUTHORIZED)
            except Exception:
                # If validation fails, proceed with refresh but log warning
                pass
        
        serializer = TokenRefreshSerializer(data={"refresh": refresh_token})
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        # If rotation provided a new refresh token, set it in cookie
        new_refresh = data.get("refresh")
        response = Response({"access": data.get("access")}, status=status.HTTP_200_OK)
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"
        response["Vary"] = "Cookie"
        
        if new_refresh:
            secure = not settings.DEBUG
            response.set_cookie(
                key="refresh",
                value=new_refresh,
                httponly=True,
                secure=secure,
                samesite="Strict",
                path="/",
            )
            
            # Create new session for the new refresh token
            try:
                token = RefreshToken(new_refresh)
                new_jti = token.payload.get('jti')
                # Get user from the old session
                if refresh_token:
                    old_token = RefreshToken(refresh_token)
                    old_jti = old_token.payload.get('jti')
                    from .models import UserSession
                    try:
                        old_session = UserSession.objects.get(refresh_token_jti=old_jti)
                        create_user_session(old_session.user, new_jti, request)
                        # Revoke old session
                        old_session.revoke(reason="Token rotated")
                    except UserSession.DoesNotExist:
                        pass
            except Exception:
                pass

        # Audit
        try:
            user = request.user if request.user.is_authenticated else None
            AuthAuditLog.objects.create(user=user, event="token_refreshed")
        except Exception:
            pass

        return response


class LogoutView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request, *args, **kwargs):
        refresh_token = request.COOKIES.get("refresh")
        if refresh_token:
            try:
                token = RefreshToken(refresh_token)
                token.blacklist()
            except Exception:
                pass

        response = Response({"detail": "logged out"}, status=status.HTTP_200_OK)
        response.delete_cookie("refresh", path="/")
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"
        response["Vary"] = "Cookie"

        # Audit
        try:
            user = request.user if request.user.is_authenticated else None
            AuthAuditLog.objects.create(user=user, event="logout")
        except Exception:
            pass

        return response
