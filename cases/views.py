from rest_framework import viewsets, status, filters
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated

from .models import Case
from .serializers import CaseSerializer, CaseAuditLogSerializer
from .permissions import CasePermission
from .services import assign_investigators, archive_case
from timeline.serializers import TimelineEventSerializer


class CaseViewSet(viewsets.ModelViewSet):
    queryset = Case.objects.all().order_by("-created_at")
    serializer_class = CaseSerializer
    permission_classes = [IsAuthenticated, CasePermission]
    throttle_scope = "cases"
    lookup_field = "pk"
    filter_backends = [filters.OrderingFilter, filters.SearchFilter]
    filterset_fields = ["status", "priority", "category", "assigned"]
    search_fields = ["case_number", "title", "description"]
    ordering_fields = ["created_at", "priority", "status"]

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user)

    @action(detail=True, methods=["post"], url_path="assign")
    def assign(self, request, pk=None):
        user_ids = request.data.get("user_ids", [])
        case = assign_investigators(pk, request.user, user_ids)
        return Response(CaseSerializer(case, context={"request": request}).data)

    @action(detail=True, methods=["post"], url_path="archive")
    def archive(self, request, pk=None):
        case = archive_case(pk, request.user)
        return Response(CaseSerializer(case, context={"request": request}).data)

    @action(detail=True, methods=["get"], url_path="audit")
    def audit(self, request, pk=None):
        case = self.get_object()
        logs = case.audit_logs.all().order_by("-timestamp")
        page = self.paginate_queryset(logs)
        if page is not None:
            serializer = CaseAuditLogSerializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = CaseAuditLogSerializer(logs, many=True)
        return Response(serializer.data)

    @action(detail=True, methods=["get"], url_path="timeline")
    def timeline(self, request, pk=None):
        case = self.get_object()
        events = case.timeline_events.select_related("user", "evidence").all().order_by("-timestamp")
        page = self.paginate_queryset(events)
        if page is not None:
            serializer = TimelineEventSerializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = TimelineEventSerializer(events, many=True)
        return Response(serializer.data)

    @action(detail=True, methods=["post"], url_path="lock")
    def lock(self, request, pk=None):
        case = self.get_object()
        user = request.user
        if case.locked_by and case.locked_by != user:
            return Response({"detail": "Case already locked"}, status=status.HTTP_409_CONFLICT)
        from django.utils import timezone

        case.locked_by = user
        case.locked_at = timezone.now()
        case.save()
        return Response(CaseSerializer(case, context={"request": request}).data)

    @action(detail=True, methods=["post"], url_path="unlock")
    def unlock(self, request, pk=None):
        case = self.get_object()
        user = request.user
        if case.locked_by and case.locked_by != user and user.role != "admin":
            return Response({"detail": "Not allowed to unlock"}, status=status.HTTP_403_FORBIDDEN)
        case.locked_by = None
        case.locked_at = None
        case.save()
        return Response(CaseSerializer(case, context={"request": request}).data)


class CaseAuditViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = Case.objects.none()
    serializer_class = CaseAuditLogSerializer

    def get_queryset(self):
        case_id = self.kwargs.get("case_pk")
        return Case.objects.get(pk=case_id).audit_logs.all()
