"""Score the exploitation probability of the recent CVEs with the active M2 version (FR-24), outside a pipeline run.

    python manage.py score_m2          # CVEs of the last 180 days, not in KEV, not scored yet or updated since
    python manage.py score_m2 --all    # every CVE of the last 180 days not in KEV

M2 is a benchmark shown next to EPSS: the priority of the alerts does not change (EPSS stays in it, FR-10).
The pipeline does the same at each run; the warehouse is refreshed by the pipeline or refresh_warehouse.
"""

from django.core.management.base import BaseCommand, CommandError

from ml.scoring import score_exploitation


class Command(BaseCommand):
    help = "Score the exploitation probability of the recent CVEs not in KEV with the active M2 version."

    def add_arguments(self, parser):
        parser.add_argument("--all", action="store_true", help="score again every CVE of the last 180 days not in KEV")

    def handle(self, *args, **options):
        result = score_exploitation(rescore=options["all"])
        if result is None:
            raise CommandError("No active M2 version: python manage.py train_m2 --activate")
        self.stdout.write(f"{result.model}: exploitation probability scored for {result.scored} CVEs "
                          "published in the last 180 days and not in KEV")
        self.stdout.write(self.style.SUCCESS("Done. Power BI: python manage.py refresh_warehouse"))
