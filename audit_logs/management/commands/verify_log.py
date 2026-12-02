from django.core.management.base import BaseCommand

from authentication.models import AccessLog
from audit_logs.integrity import read_head, verify_integrity, write_current_head


class Command(BaseCommand):
    help = "Verify the SentryTrace append-only audit hash chain."

    def add_arguments(self, parser):
        parser.add_argument("--initialize-anchor", action="store_true",
                            help="Create the external checkpoint after a verified restore/migration.")

    def handle(self, *args, **options):
        check_anchor = not options["initialize_anchor"] or read_head() is not None
        result = verify_integrity(check_anchor=check_anchor)
        if result["valid"]:
            anchored = read_head()
            if anchored is None:
                if AccessLog.objects.exists() and not options["initialize_anchor"]:
                    self.stderr.write(self.style.ERROR(
                        "No external checkpoint exists. Review the database backup and run verify_log --initialize-anchor once."
                    ))
                    raise SystemExit(2)
                anchored = write_current_head(force=options["initialize_anchor"])
                if anchored is None:
                    self.stderr.write(self.style.ERROR("Could not initialize audit checkpoint."))
                    raise SystemExit(2)
                self.stdout.write("Initialized the external audit checkpoint.")
            self.stdout.write(self.style.SUCCESS(f"OK: verified {result['checked']} audit entries."))
            return
        if "checkpoint is missing" in result["reason"] and not options["initialize_anchor"]:
            self.stderr.write(self.style.ERROR(
                "The audit checkpoint is missing. Review a trusted database backup and run verify_log --initialize-anchor once if this is a verified restore."
            ))
            raise SystemExit(2)
        self.stderr.write(self.style.ERROR(
            f"INTEGRITY FAILURE at log #{result['first_bad_id']} after {result['checked']} valid entries: {result['reason']}"
        ))
        raise SystemExit(1)
