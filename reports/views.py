from django.http import FileResponse
from rest_framework import filters, status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from accounts.models import Role

from cases.models import Case

from .models import CaseReport
from .permissions import ReportPermission
from .serializers import CaseReportSerializer
from .services import generate_case_report


class CaseReportViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = CaseReport.objects.select_related("case", "generated_by").all().order_by("-created_at")
    serializer_class = CaseReportSerializer
    permission_classes = [IsAuthenticated, ReportPermission]
    throttle_scope = "reports"
    filter_backends = [filters.OrderingFilter]
    ordering_fields = ["created_at", "file_size"]

    def get_queryset(self):
        queryset = super().get_queryset()
        case_id = self.request.query_params.get("case")
        if case_id:
            queryset = queryset.filter(case_id=case_id)
        return queryset

    @action(detail=True, methods=["get"], url_path="download")
    def download(self, request, pk=None):
        report = self.get_object()
        try:
            response = FileResponse(report.pdf_file.open("rb"), as_attachment=True, filename=report.file_name, content_type="application/pdf")
            response["Cache-Control"] = "no-store"
            response["Pragma"] = "no-cache"
            return response
        except Exception as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    @action(detail=False, methods=["post"], url_path="generate")
    def generate(self, request):
        case_id = request.data.get("case")
        if not case_id:
            return Response({"detail": "case is required"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            case = Case.objects.get(pk=case_id)
        except Case.DoesNotExist:
            return Response({"detail": "Case not found"}, status=status.HTTP_404_NOT_FOUND)

        if request.user.role not in (Role.ADMIN, Role.INVESTIGATOR, Role.SUPERVISOR):
            return Response({"detail": "Not permitted"}, status=status.HTTP_403_FORBIDDEN)

        report = generate_case_report(case, user=request.user)
        return Response(self.get_serializer(report).data, status=status.HTTP_201_CREATED)
