from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework.test import APIRequestFactory, force_authenticate

from accounts.models import Role
from cases.models import Case
from cases.serializers import CaseSerializer
from evidence.models import Evidence
from evidence.views import EvidenceViewSet

from .models import CaseReport
from .services import generate_case_report
from .views import CaseReportViewSet


User = get_user_model()


class ReportTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="investigator", password="testpass123", role=Role.INVESTIGATOR)
        self.factory = APIRequestFactory()

    def _create_case(self):
        request = self.factory.post("/api/cases/", {})
        force_authenticate(request, user=self.user)
        request.user = self.user
        serializer = CaseSerializer(
            data={"case_number": "C-400", "title": "Report Case", "description": ""},
            context={"request": request},
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)
        return serializer.save()

    def _upload_evidence(self, case):
        file_obj = SimpleUploadedFile("evidence.txt", b"report evidence", content_type="text/plain")
        request = self.factory.post(
            "/api/evidence/upload/",
            {
                "case": case.id,
                "evidence_type": Evidence.EvidenceType.DOCUMENT,
                "title": "Report Evidence",
                "description": "",
                "source_platform": "X",
                "file": file_obj,
                "original_url": "",
            },
        )
        force_authenticate(request, user=self.user)
        request.user = self.user
        response = EvidenceViewSet.as_view({"post": "upload"})(request)
        self.assertEqual(response.status_code, 201)
        return Evidence.objects.get(title="Report Evidence")

    def test_generate_case_report_creates_pdf_and_record(self):
        case = self._create_case()
        evidence = self._upload_evidence(case)
        report = generate_case_report(case, user=self.user)

        self.assertEqual(report.case_id, case.id)
        self.assertTrue(report.file_name.endswith(".pdf"))
        self.assertGreater(report.file_size, 0)
        self.assertEqual(len(report.report_sha256), 64)
        self.assertIn("evidence_list", report.report_data)
        self.assertTrue(CaseReport.objects.filter(case=case).exists())
        self.assertTrue(case.timeline_events.filter(event_type="report_generated").exists())
        self.assertTrue(report.report_data["evidence_list"])
        self.assertEqual(report.report_data["evidence_list"][0]["id"], evidence.id)

        report.pdf_file.open("rb")
        header = report.pdf_file.read(5)
        report.pdf_file.close()
        self.assertEqual(header, b"%PDF-")

    def test_generate_endpoint_returns_download_url(self):
        case = self._create_case()
        self._upload_evidence(case)
        request = self.factory.post("/api/reports/generate/", {"case": case.pk}, format="json")
        force_authenticate(request, user=self.user)
        request.user = self.user
        response = CaseReportViewSet.as_view({"post": "generate"})(request)

        self.assertEqual(response.status_code, 201)
        self.assertIn("download_url", response.data)
        self.assertTrue(CaseReport.objects.filter(case=case).exists())

    def test_download_endpoint_returns_pdf(self):
        case = self._create_case()
        self._upload_evidence(case)
        report = generate_case_report(case, user=self.user)
        request = self.factory.get(f"/api/reports/{report.pk}/download/")
        force_authenticate(request, user=self.user)
        request.user = self.user
        response = CaseReportViewSet.as_view({"get": "download"})(request, pk=report.pk)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
