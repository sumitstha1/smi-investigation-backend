import json
import os
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from io import StringIO

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command, CommandError
from django.test import RequestFactory, TestCase, override_settings
from rest_framework.test import force_authenticate

from accounts.models import Role
from cases.models import Case

from .audit import classify_worm_records, export_worm_audit_bundle, list_worm_records, log_evidence_action
from .models import Evidence, EvidenceAuditLog, HashRecord
from .views import EvidenceViewSet


User = get_user_model()


@override_settings(AUDIT_WORM_ROOT="")
class EvidenceHardeningTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="investigator", password="testpass123", role=Role.INVESTIGATOR)
        self.case = Case.objects.create(case_number="C-100", title="Test Case", created_by=self.user)

    def _create_evidence(self):
        file_obj = SimpleUploadedFile("evidence.txt", b"hello world", content_type="text/plain")
        return Evidence.objects.create(
            case=self.case,
            evidence_type=Evidence.EvidenceType.DOCUMENT,
            title="Test Evidence",
            description="",
            source_platform="X",
            file=file_obj,
            file_name="evidence.txt",
            file_size=file_obj.size,
            mime_type=file_obj.content_type,
            uploaded_by=self.user,
        )

    def test_audit_helper_creates_log_with_ip_and_user(self):
        evidence = self._create_evidence()
        factory = RequestFactory()
        request = factory.get("/api/evidence/%s/" % evidence.pk, HTTP_X_FORWARDED_FOR="203.0.113.10, 10.0.0.1")
        request.user = self.user

        log_evidence_action(request, evidence, EvidenceAuditLog.Action.VIEW)

        log = EvidenceAuditLog.objects.latest("timestamp")
        self.assertEqual(log.evidence_id, evidence.id)
        self.assertEqual(log.user_id, self.user.id)
        self.assertEqual(log.ip_address, "203.0.113.10")
        self.assertEqual(log.action, EvidenceAuditLog.Action.VIEW)

    def test_audit_log_is_immutable(self):
        evidence = self._create_evidence()
        log = EvidenceAuditLog.objects.create(evidence=evidence, user=self.user, action=EvidenceAuditLog.Action.DOWNLOAD, ip_address="198.51.100.20")

        log.details = {"changed": True}
        with self.assertRaises(ValueError):
            log.save()

        with self.assertRaises(ValueError):
            log.delete()

    def test_hash_record_is_immutable(self):
        evidence = self._create_evidence()
        record = HashRecord.objects.create(evidence=evidence, algorithm=HashRecord.Algorithm.SHA256, hex_value="abc123")

        record.hex_value = "def456"
        with self.assertRaises(ValueError):
            record.save()

    def test_retrieve_logs_view_action(self):
        evidence = self._create_evidence()
        factory = RequestFactory()
        request = factory.get("/api/evidence/%s/" % evidence.pk)
        force_authenticate(request, user=self.user)

        response = EvidenceViewSet.as_view({"get": "retrieve"})(request, pk=evidence.pk)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(EvidenceAuditLog.objects.filter(evidence=evidence, action=EvidenceAuditLog.Action.VIEW).exists())

    @override_settings(AUDIT_WORM_ROOT="")
    def test_worm_retention_classifies_and_exports_bundle(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            active_dir = os.path.join(temp_dir, "2026-06-01")
            old_dir = os.path.join(temp_dir, "2026-01-01")
            os.makedirs(active_dir, exist_ok=True)
            os.makedirs(old_dir, exist_ok=True)

            active_file = os.path.join(active_dir, "active.jsonl")
            old_file = os.path.join(old_dir, "old.jsonl")
            with open(active_file, "w", encoding="utf-8") as handle:
                handle.write("{\"ok\":true}\n")
            with open(old_file, "w", encoding="utf-8") as handle:
                handle.write("{\"ok\":false}\n")

            now = datetime(2026, 6, 1, tzinfo=timezone.utc)
            os.utime(active_file, (now.timestamp(), now.timestamp()))
            old_time = datetime(2025, 1, 1, tzinfo=timezone.utc).timestamp()
            os.utime(old_file, (old_time, old_time))

            classification = classify_worm_records(root=temp_dir, retention_days=30, now=now)
            self.assertEqual(len(classification["active"]), 1)
            self.assertEqual(len(classification["export_eligible"]), 1)

            bundle_path = export_worm_audit_bundle(root=temp_dir, destination=temp_dir, retention_days=30)
            self.assertTrue(os.path.exists(bundle_path))

            with zipfile.ZipFile(bundle_path, "r") as archive:
                names = set(archive.namelist())
                self.assertIn("manifest.json", names)
                self.assertIn("retention_policy.json", names)
                self.assertIn("2026-01-01/old.jsonl", names)
                self.assertNotIn("2026-06-01/active.jsonl", names)

                manifest = json.loads(archive.read("manifest.json"))
                self.assertEqual(manifest["record_count"], 1)

            records = list_worm_records(root=temp_dir)
            self.assertEqual(len(records), 2)

    def test_export_worm_audit_management_command_writes_bundle(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source_dir = os.path.join(temp_dir, "worm")
            destination_dir = os.path.join(temp_dir, "exports")
            os.makedirs(os.path.join(source_dir, "2025-01-01"), exist_ok=True)

            old_file = os.path.join(source_dir, "2025-01-01", "old.jsonl")
            with open(old_file, "w", encoding="utf-8") as handle:
                handle.write("{\"case\":\"c-1\"}\n")
            old_time = datetime(2025, 1, 1, tzinfo=timezone.utc).timestamp()
            os.utime(old_file, (old_time, old_time))

            out = StringIO()
            call_command(
                "export_worm_audit",
                root=source_dir,
                destination=destination_dir,
                retention_days=30,
                stdout=out,
            )

            message = out.getvalue()
            self.assertIn("WORM audit export created:", message)
            created_files = [name for name in os.listdir(destination_dir) if name.endswith(".zip")]
            self.assertEqual(len(created_files), 1)

    def test_export_worm_audit_command_errors_without_root(self):
        with self.assertRaises(CommandError):
            call_command("export_worm_audit", root=None, destination=None, retention_days=30)
