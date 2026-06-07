from rest_framework import filters, status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from cases.models import Case
from evidence.models import Evidence

from .models import OSINTResult
from .permissions import OSINTPermission
from .serializers import OSINTResultSerializer
from .services import run_osint_scan
from security.throttling import SensitiveOperationRateThrottle


class OSINTResultViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = OSINTResult.objects.select_related("case", "evidence", "created_by").all().order_by("-created_at")
    serializer_class = OSINTResultSerializer
    permission_classes = [IsAuthenticated, OSINTPermission]
    throttle_scope = "osint"
    filter_backends = [filters.OrderingFilter, filters.SearchFilter]
    ordering_fields = ["created_at", "tool", "status"]
    search_fields = ["target_value", "stdout", "stderr"]

    def get_queryset(self):
        queryset = super().get_queryset()
        case_id = self.request.query_params.get("case")
        evidence_id = self.request.query_params.get("evidence")
        tool = self.request.query_params.get("tool")
        if case_id:
            queryset = queryset.filter(case_id=case_id)
        if evidence_id:
            queryset = queryset.filter(evidence_id=evidence_id)
        if tool:
            queryset = queryset.filter(tool=tool)
        return queryset

    @action(detail=False, methods=["post"], url_path="run", throttle_classes=[SensitiveOperationRateThrottle])
    def run(self, request):
        case_id = request.data.get("case")
        tool = request.data.get("tool")
        target_kind = request.data.get("target_kind")
        target_value = request.data.get("target_value", "")
        evidence_id = request.data.get("evidence") or request.data.get("evidence_id")

        if not case_id or not tool or not target_kind:
            return Response({"detail": "case, tool, and target_kind are required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            case = Case.objects.get(pk=case_id)
        except Case.DoesNotExist:
            return Response({"detail": "Case not found"}, status=status.HTTP_404_NOT_FOUND)

        evidence = None
        if evidence_id:
            try:
                evidence = Evidence.objects.get(pk=evidence_id, case=case)
            except Evidence.DoesNotExist:
                return Response({"detail": "Evidence not found for this case"}, status=status.HTTP_404_NOT_FOUND)

        try:
            result = run_osint_scan(
                case=case,
                tool=tool,
                target_kind=target_kind,
                target_value=target_value,
                created_by=request.user,
                evidence=evidence,
            )
        except Exception as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(self.get_serializer(result).data, status=status.HTTP_201_CREATED)
