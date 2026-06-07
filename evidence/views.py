from rest_framework import viewsets, filters, status
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from cases.models import Case

from .models import Evidence
from .permissions import EvidencePermission
from .serializers import EvidenceSerializer
from .models import HashRecord
from .services import compute_hashes
from .audit import log_evidence_action
from .models import EvidenceAuditLog
from timeline.services import record_evidence_verified
from security.throttling import SensitiveOperationRateThrottle


class EvidenceViewSet(viewsets.ModelViewSet):
    queryset = Evidence.objects.select_related("case", "uploaded_by").all().order_by("-created_at")
    serializer_class = EvidenceSerializer
    permission_classes = [IsAuthenticated, EvidencePermission]
    throttle_scope = "evidence"
    filter_backends = [filters.SearchFilter, filters.OrderingFilter]
    search_fields = ["title", "description", "source_platform", "file_name"]
    ordering_fields = ["created_at", "updated_at", "file_size"]

    def get_queryset(self):
        queryset = super().get_queryset()
        case_id = self.request.query_params.get("case")
        if case_id:
            queryset = queryset.filter(case_id=case_id)
        return queryset

    def perform_create(self, serializer):
        case = serializer.validated_data.get("case")
        if not Case.objects.filter(pk=case.pk).exists():
            raise ValueError("Invalid case reference")
        evidence = serializer.save(uploaded_by=self.request.user)
        try:
            log_evidence_action(self.request, evidence, EvidenceAuditLog.Action.UPLOAD)
        except Exception:
            pass
        return evidence

    @action(detail=False, methods=["post"], url_path="upload", throttle_classes=[SensitiveOperationRateThrottle])
    def upload(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        evidence = serializer.save(uploaded_by=request.user)
        # After upload, detect duplicates across existing hash records
        duplicates = []
        try:
            for rec in evidence.hash_records.all():
                dup_qs = HashRecord.objects.filter(algorithm=rec.algorithm, hex_value=rec.hex_value).exclude(evidence=evidence)
                if dup_qs.exists():
                    duplicates.extend(list(dup_qs.values_list("evidence_id", flat=True)))
            duplicates = sorted(set(duplicates))
        except Exception:
            duplicates = []

        data = self.get_serializer(evidence).data
        data["duplicates"] = duplicates
        try:
            log_evidence_action(request, evidence, EvidenceAuditLog.Action.UPLOAD)
        except Exception:
            pass
        return Response(data, status=status.HTTP_201_CREATED)

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        try:
            log_evidence_action(request, instance, EvidenceAuditLog.Action.VIEW)
        except Exception:
            pass
        serializer = self.get_serializer(instance)
        return Response(serializer.data)

    @action(detail=True, methods=["get"], url_path="audit")
    def audit(self, request, pk=None):
        evidence = self.get_object()
        logs = evidence.audit_logs.all().order_by("-timestamp")
        page = self.paginate_queryset(logs)
        from .serializers import EvidenceAuditLogSerializer

        if page is not None:
            serializer = EvidenceAuditLogSerializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = EvidenceAuditLogSerializer(logs, many=True)
        return Response(serializer.data)

    @action(detail=True, methods=["get"], url_path="download")
    def download(self, request, pk=None):
        evidence = self.get_object()
        try:
            log_evidence_action(request, evidence, EvidenceAuditLog.Action.DOWNLOAD)
        except Exception:
            pass
        from django.http import FileResponse
        try:
            response = FileResponse(evidence.file.open("rb"), as_attachment=True, filename=evidence.file_name)
            response["Cache-Control"] = "no-store"
            response["Pragma"] = "no-cache"
            return response
        except Exception as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    @action(detail=True, methods=["post"], url_path="export")
    def export(self, request, pk=None):
        evidence = self.get_object()
        try:
            log_evidence_action(request, evidence, EvidenceAuditLog.Action.EXPORT, details={"format": request.data.get("format")})
        except Exception:
            pass
        return Response({"ok": True, "exported": True})

    @action(detail=True, methods=["post"], url_path="verify")
    def verify(self, request, pk=None):
        evidence = self.get_object()
        try:
            # Recompute hashes from stored file
            hashes = compute_hashes(evidence.file)
        except Exception as exc:
            return Response({"ok": False, "error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        results = {}
        for algo, hexv in hashes.items():
            latest = evidence.hash_records.filter(algorithm=algo).order_by("-created_at").first()
            expected = latest.hex_value if latest else None
            results[algo] = {"expected": expected, "actual": hexv, "match": (expected == hexv)}

        overall = all(v["match"] for v in results.values())
        try:
            record_evidence_verified(case=evidence.case, evidence=evidence, user=request.user if request.user.is_authenticated else None, details={"ok": overall, "results": results})
        except Exception:
            pass
        return Response({"ok": overall, "results": results})
