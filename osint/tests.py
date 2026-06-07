from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework.test import APIRequestFactory, force_authenticate

from accounts.models import Role
from cases.models import Case
from evidence.models import Evidence

from .models import OSINTResult
from .services import run_osint_scan
from .views import OSINTResultViewSet


User = get_user_model()


@override_settings(OSINT_SHERLOCK_COMMAND='python -c "print(\"username hit\")"', OSINT_REVERSE_IMAGE_COMMAND='python -c "print(\"image hit\")"')
class OSINTTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="investigator", password="testpass123", role=Role.INVESTIGATOR)
        self.factory = APIRequestFactory()
        self.case = Case.objects.create(case_number="C-300", title="OSINT Case", created_by=self.user)

    def _create_evidence(self):
        file_obj = SimpleUploadedFile("image.jpg", b"fake image", content_type="image/jpeg")
        return Evidence.objects.create(
            case=self.case,
            evidence_type=Evidence.EvidenceType.IMAGE,
            title="OSINT Evidence",
            description="",
            source_platform="X",
            file=file_obj,
            file_name="image.jpg",
            file_size=file_obj.size,
            mime_type=file_obj.content_type,
            uploaded_by=self.user,
        )

    @patch("osint.services.subprocess.run")
    def test_run_username_osint_stores_result(self, mocked_run):
        mocked_run.return_value = type("Result", (), {"stdout": "found\n", "stderr": "", "returncode": 0})()
        result = run_osint_scan(
            case=self.case,
            tool=OSINTResult.Tool.SHERLOCK,
            target_kind=OSINTResult.TargetKind.USERNAME,
            target_value="alice",
            created_by=self.user,
        )
        self.assertEqual(result.status, OSINTResult.Status.SUCCESS)
        self.assertIn("username hit", result.command_line)
        self.assertEqual(result.stdout, "found\n")

    @patch("osint.services.subprocess.run")
    def test_run_reverse_image_osint_stores_result(self, mocked_run):
        mocked_run.return_value = type("Result", (), {"stdout": "image found\n", "stderr": "", "returncode": 0})()
        evidence = self._create_evidence()
        result = run_osint_scan(
            case=self.case,
            tool=OSINTResult.Tool.REVERSE_IMAGE,
            target_kind=OSINTResult.TargetKind.IMAGE,
            target_value="image.jpg",
            created_by=self.user,
            evidence=evidence,
        )
        self.assertEqual(result.status, OSINTResult.Status.SUCCESS)
        self.assertIn(evidence.file.path, result.command_line)

    @patch("osint.services.subprocess.run")
    def test_run_endpoint_returns_stored_result(self, mocked_run):
        mocked_run.return_value = type("Result", (), {"stdout": "found\n", "stderr": "", "returncode": 0})()
        request = self.factory.post(
            "/api/osint/run/",
            {
                "case": self.case.pk,
                "tool": OSINTResult.Tool.SHERLOCK,
                "target_kind": OSINTResult.TargetKind.USERNAME,
                "target_value": "alice",
            },
            format="json",
        )
        force_authenticate(request, user=self.user)
        request.user = self.user
        response = OSINTResultViewSet.as_view({"post": "run"})(request)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(OSINTResult.objects.filter(case=self.case).count(), 1)

    @patch("osint.services.subprocess.run")
    def test_list_endpoint_filters_by_case(self, mocked_run):
        mocked_run.return_value = type("Result", (), {"stdout": "found\n", "stderr": "", "returncode": 0})()
        run_osint_scan(
            case=self.case,
            tool=OSINTResult.Tool.SHERLOCK,
            target_kind=OSINTResult.TargetKind.USERNAME,
            target_value="alice",
            created_by=self.user,
        )
        request = self.factory.get(f"/api/osint/?case={self.case.pk}")
        force_authenticate(request, user=self.user)
        request.user = self.user
        response = OSINTResultViewSet.as_view({"get": "list"})(request)
        self.assertEqual(response.status_code, 200)
        payload = response.data
        self.assertTrue(payload["results"] if isinstance(payload, dict) and "results" in payload else payload)
