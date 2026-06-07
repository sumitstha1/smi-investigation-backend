from django.core.management.base import BaseCommand, CommandError

from evidence.audit import export_worm_audit_bundle


class Command(BaseCommand):
    help = "Export append-only WORM audit records into a forensic ZIP bundle."

    def add_arguments(self, parser):
        parser.add_argument("--root", dest="root", default=None, help="Override AUDIT_WORM_ROOT for this export run.")
        parser.add_argument("--destination", dest="destination", default=None, help="Directory where the export bundle will be written.")
        parser.add_argument("--retention-days", dest="retention_days", type=int, default=None, help="Retention window in days; older records are exported.")
        parser.add_argument("--include-all", action="store_true", dest="include_all", help="Include active records too, not only export-eligible ones.")

    def handle(self, *args, **options):
        try:
            bundle_path = export_worm_audit_bundle(
                root=options.get("root"),
                destination=options.get("destination"),
                retention_days=options.get("retention_days"),
                include_all=options.get("include_all", False),
            )
        except FileNotFoundError as exc:
            raise CommandError(str(exc)) from exc

        self.stdout.write(self.style.SUCCESS(f"WORM audit export created: {bundle_path}"))
        return str(bundle_path)