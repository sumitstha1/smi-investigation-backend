from django.contrib.auth import get_user_model
from accounts.models import Role
from django.urls import reverse
from rest_framework.test import APITestCase
from rest_framework import status

from .models import Case, CaseAuditLog


User = get_user_model()


class CaseAPITest(APITestCase):
    def setUp(self):
        self.admin = User.objects.create_user(username="admin", password="adminpass", role=Role.ADMIN)
        self.inv = User.objects.create_user(username="inv", password="invpass", role=Role.INVESTIGATOR)
        self.viewer = User.objects.create_user(username="viewer", password="viewerpass", role=Role.VIEWER)

    def test_create_case_by_investigator(self):
        self.client.force_authenticate(user=self.inv)
        url = reverse("cases-list")
        data = {"case_number": "C-001", "title": "Test case"}
        resp = self.client.post(url, data, format="json")
        self.assertEqual(resp.status_code, status.HTTP_201_CREATED)
        self.assertTrue(Case.objects.filter(case_number="C-001").exists())

    def test_create_case_by_viewer_denied(self):
        self.client.force_authenticate(user=self.viewer)
        url = reverse("cases-list")
        data = {"case_number": "C-002", "title": "Viewer case"}
        resp = self.client.post(url, data, format="json")
        self.assertIn(resp.status_code, (status.HTTP_403_FORBIDDEN, status.HTTP_400_BAD_REQUEST))

    def test_archive_by_admin(self):
        case = Case.objects.create(case_number="C-003", title="To archive", created_by=self.inv)
        self.client.force_authenticate(user=self.admin)
        url = reverse("cases-archive", kwargs={"pk": case.pk})
        resp = self.client.post(url)
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        case.refresh_from_db()
        self.assertEqual(case.status, Case.Status.ARCHIVED)

    def test_lock_prevents_update(self):
        case = Case.objects.create(case_number="C-004", title="Lock test", created_by=self.inv)
        case.locked_by = self.admin
        case.save()
        self.client.force_authenticate(user=self.inv)
        url = reverse("cases-detail", kwargs={"pk": case.pk})
        resp = self.client.patch(url, {"title": "New title"}, format="json")
        self.assertIn(resp.status_code, (status.HTTP_403_FORBIDDEN, status.HTTP_400_BAD_REQUEST))

    def test_audit_log_created_on_create(self):
        self.client.force_authenticate(user=self.inv)
        url = reverse("cases-list")
        data = {"case_number": "C-005", "title": "Audit case"}
        resp = self.client.post(url, data, format="json")
        self.assertEqual(resp.status_code, status.HTTP_201_CREATED)
        case = Case.objects.get(case_number="C-005")
        self.assertTrue(CaseAuditLog.objects.filter(case=case, event="created").exists())
