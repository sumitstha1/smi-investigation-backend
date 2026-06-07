from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import RequestFactory, TestCase
from rest_framework.test import APIRequestFactory, force_authenticate

from accounts.models import Role
from cases.models import Case
from cases.serializers import CaseSerializer
from cases.views import CaseViewSet

from evidence.models import Evidence, EvidenceAuditLog
from evidence.views import EvidenceViewSet

from .models import TimelineEvent


User = get_user_model()


class TimelineTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="investigator", password="testpass123", role=Role.INVESTIGATOR)
        self.factory = APIRequestFactory()

    def _create_case(self):
        request = self.factory.post("/api/cases/", {})
        force_authenticate(request, user=self.user)
        request.user = self.user
        serializer = CaseSerializer(
            data={"case_number": "C-200", "title": "Timeline Case", "description": ""},
            context={"request": request},
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)
        return serializer.save()

    def _upload_evidence(self, case):
        file_obj = SimpleUploadedFile("evidence.txt", b"timeline evidence", content_type="text/plain")
        request = self.factory.post(
            "/api/evidence/upload/",
            {
                "case": case.id,
                "evidence_type": Evidence.EvidenceType.DOCUMENT,
                "title": "Timeline Evidence",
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
        return Evidence.objects.get(title="Timeline Evidence")

    def test_case_created_generates_timeline_event(self):
        case = self._create_case()
        self.assertTrue(TimelineEvent.objects.filter(case=case, event_type=TimelineEvent.EventType.CASE_CREATED).exists())

    def test_evidence_upload_generates_timeline_event(self):
        case = self._create_case()
        evidence = self._upload_evidence(case)
        self.assertTrue(TimelineEvent.objects.filter(case=case, event_type=TimelineEvent.EventType.EVIDENCE_UPLOADED, evidence=evidence).exists())

    def test_evidence_verify_generates_timeline_event(self):
        case = self._create_case()
        evidence = self._upload_evidence(case)
        request = self.factory.post(f"/api/evidence/{evidence.pk}/verify/", {})
        force_authenticate(request, user=self.user)
        request.user = self.user
        response = EvidenceViewSet.as_view({"post": "verify"})(request, pk=evidence.pk)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(TimelineEvent.objects.filter(case=case, event_type=TimelineEvent.EventType.EVIDENCE_VERIFIED, evidence=evidence).exists())

    def test_case_timeline_endpoint_returns_events(self):
        case = self._create_case()
        self._upload_evidence(case)
        request = self.factory.get(f"/api/cases/{case.pk}/timeline/")
        force_authenticate(request, user=self.user)
        response = CaseViewSet.as_view({"get": "timeline"})(request, pk=case.pk)
        self.assertEqual(response.status_code, 200)
        payload = response.data
        self.assertTrue(payload["results"] if isinstance(payload, dict) and "results" in payload else payload)
