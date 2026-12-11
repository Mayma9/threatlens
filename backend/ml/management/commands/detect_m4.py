"""Register a version of model M4 (#26): the thresholds of a spike, with their evaluation on the ThreatFox history.

    python manage.py detect_m4                   # new version with the default thresholds, not active
    python manage.py detect_m4 --min-iocs 50     # a stricter version, to compare in the admin (ML models)
    python manage.py detect_m4 --activate        # new version, active: its campaign alerts are written now
    python manage.py detect_m4 --refresh         # campaign alerts again with the active version, as a pipeline run

Nothing is trained (ml/m4.py): a spike is a day far above the median of the 14 previous days of a malware family,
and consecutive spike days are one campaign alert. Only counts of IOCs are read, never their values (risk R9).
A day is scored after at least 7 previous full days of ThreatFox history. Each pipeline run then writes the
campaign alerts again with the active version (ml/campaigns.py).
"""

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from ml import m4
from ml.campaigns import ALGORITHM, NAME, detect_campaigns, run_detection, write_alerts
from ml.models import MLModel, MLTask

TOP = 5


class Command(BaseCommand):
    help = "Register a version of M4 (campaign alerts on spikes of new IOCs) or write its campaign alerts again."

    def add_arguments(self, parser):
        defaults = m4.Settings()
        parser.add_argument("--min-score", type=float, default=defaults.min_score,
                            help=f"minimum score of a spike day (default {defaults.min_score})")
        parser.add_argument("--min-iocs", type=int, default=defaults.min_iocs,
                            help=f"minimum new IOCs of the family that day (default {defaults.min_iocs})")
        parser.add_argument("--min-ratio", type=float, default=defaults.min_ratio,
                            help=f"minimum ratio to the baseline (default {defaults.min_ratio})")
        parser.add_argument("--activate", action="store_true", help="use this version: its campaign alerts are written")
        parser.add_argument("--refresh", action="store_true",
                            help="write the campaign alerts again with the active version (no new version)")

    def handle(self, *args, **options):
        if options["refresh"]:
            result = detect_campaigns()
            if result is None:
                raise CommandError("No active M4 version: python manage.py detect_m4 --activate")
            self.stdout.write(self.style.SUCCESS(
                f"{result.model}: {result.alerts} campaign alerts, days up to {result.last_full_day}"))
            return

        settings = m4.Settings(min_score=options["min_score"], min_iocs=options["min_iocs"],
                               min_ratio=options["min_ratio"])
        detection = run_detection(settings)
        metrics, history = detection.metrics, detection.metrics["history"]
        if not history["scored_days"]:
            raise CommandError(
                f"Not enough ThreatFox history: {history['full_days']} full days, a day is scored after "
                f"{settings.min_history}. Run the pipeline (--source threatfox) for a few more days.")

        versions = MLModel.objects.filter(name=NAME).values_list("version", flat=True)
        version = str(max((int(v) for v in versions if v.isdigit()), default=0) + 1)
        registered = MLModel.objects.create(
            name=NAME, task=MLTask.CAMPAIGN, version=version, artifact="", metrics=metrics, algorithm=ALGORITHM,
            trained_at=timezone.now(),
        )

        self.stdout.write(f"History: {history['full_days']} full days ({history['first_full_day']} to "
                          f"{history['last_full_day']}), {history['scored_days']} scored, "
                          f"{history['families']} families")
        self.stdout.write(f"Settings: score >= {settings.min_score}, at least {settings.min_iocs} new IOCs and "
                          f"{settings.min_ratio} times the baseline")
        self.stdout.write(f"{metrics['spikes']} spike days in {metrics['families_with_spikes']} families, "
                          f"{metrics['episodes']} campaign alerts (about {metrics['episodes_per_week']} a week)")
        self.stdout.write("Campaign alerts by threshold (score x new IOCs):")
        self.stdout.write("  score  " + "".join(f"{iocs:>8}" for iocs in m4.SENSITIVITY_IOCS))
        for score in m4.SENSITIVITY_SCORES:
            line = "".join(f"{metrics['sensitivity'][f'score_{score}_iocs_{iocs}']['episodes']:>8}"
                           for iocs in m4.SENSITIVITY_IOCS)
            self.stdout.write(f"  >= {score:<4}{line}")
        for row in detection.episodes.head(TOP).itertuples(index=False):
            self.stdout.write(f"  {row.family}: {row.start} to {row.end}, {row.iocs:,} new IOCs, "
                              f"peak {row.peak_iocs:,} against {row.peak_baseline:g} a day")

        self.stdout.write(self.style.SUCCESS(f"{registered} registered"))
        if options["activate"]:
            registered.activate()
            written = write_alerts(registered, detection)
            self.stdout.write(f"{registered} is active: {written} campaign alerts written")
        else:
            self.stdout.write("Not active: run again with --activate, or activate it in the admin (ML models)")
