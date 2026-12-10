"""Train model M2 (FR-24, US13) on the CVEs of the database and register it as a new version.

    python manage.py train_m2              # new version, not active
    python manage.py train_m2 --activate   # new version, used by the next scoring
    python manage.py train_m2 --no-download  # compare with the EPSS files already in data/staging/epss only

The settings are chosen on the validation period; the test period is measured once, against the EPSS score of
the Sunday after publication for the same CVEs (about 48 dated EPSS files, about 90 MB, downloaded once into
data/staging/epss/, git-ignored); then the model is refit on every labelled CVE (ml/m2.py: train).
The model file and its metrics file go to ml/models/ (git-ignored: each machine numbers its own versions),
the version and its metrics to ml_mlmodel. The notebook ml/notebooks/m2_exploitation.ipynb explains the choices.
M2 is a benchmark: EPSS stays in the priority score (FR-10). Train again after each quarter of new KEV additions.
"""

import json
from pathlib import Path

import joblib
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.utils import timezone

from ml import m2
from ml.models import MLModel, MLTask

NAME = "m2-exploitation"
ALGORITHM = "Gradient boosting (HistGradientBoosting) on the CNA record: CVSS, CNA, CWEs, vendors, text (TF-IDF + SVD)"


class Command(BaseCommand):
    help = "Train model M2 (exploitation within 180 days of publication) and register it as a new model version."

    def add_arguments(self, parser):
        parser.add_argument("--since", default=m2.TRAIN_FROM, help=f"first publication date used (default {m2.TRAIN_FROM})")
        parser.add_argument("--valid-from", default=m2.VALID_FROM, help=f"start of the validation period (default {m2.VALID_FROM})")
        parser.add_argument("--gap-from", default=m2.GAP_FROM, help=f"start of the unused gap (default {m2.GAP_FROM})")
        parser.add_argument("--test-from", default=m2.TEST_FROM, help=f"start of the test period (default {m2.TEST_FROM})")
        parser.add_argument("--activate", action="store_true", help="use this version for scoring")
        parser.add_argument("--no-download", action="store_true",
                            help="do not download EPSS files: compare with the files already in data/staging/epss")

    def handle(self, *args, **options):
        try:
            data, snapshot = m2.load_labelled(connection, options["since"])
        except ValueError as error:
            raise CommandError(str(error)) from error
        self.stdout.write(f"{len(data):,} CVEs published from {options['since']} with a known label "
                          f"(KEV snapshot {snapshot}, horizon {m2.HORIZON_DAYS} days)")
        epss_folder = Path(settings.STAGING_DIR) / "epss"
        try:
            model, metrics = m2.train(
                data, snapshot=snapshot, valid_from=options["valid_from"], gap_from=options["gap_from"],
                test_from=options["test_from"], epss_source=m2.epss_files(epss_folder, download=not options["no_download"]),
                log=self.stdout.write,
            )
        except ValueError as error:
            raise CommandError(str(error)) from error

        versions = MLModel.objects.filter(name=NAME).values_list("version", flat=True)
        version = str(max((int(v) for v in versions if v.isdigit()), default=0) + 1)
        folder = settings.ML_MODELS_DIR
        folder.mkdir(parents=True, exist_ok=True)
        artifact = f"m2_exploitation_v{version}.joblib"
        joblib.dump(model, folder / artifact, compress=3)
        (folder / f"m2_exploitation_v{version}_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

        registered = MLModel.objects.create(
            name=NAME, task=MLTask.EXPLOITATION, version=version, artifact=artifact, metrics=metrics,
            algorithm=ALGORITHM, trained_at=timezone.now(),
        )
        if options["activate"]:
            registered.activate()

        compared = metrics["compared_with_epss"]
        summary = f"{registered} saved in ml/models/{artifact}: test PR-AUC {metrics['pr_auc']}"
        if "epss" in compared:
            summary += (f"; same {compared['cves']:,} CVEs: PR-AUC M2 {compared['m2']['pr_auc']} against EPSS "
                        f"{compared['epss']['pr_auc']}, precision@50 M2 {compared['m2']['precision_at_50']} against "
                        f"EPSS {compared['epss']['precision_at_50']}")
        self.stdout.write(self.style.SUCCESS(summary))
        if compared["epss_files_missing"]:
            self.stdout.write(self.style.WARNING(
                f"{compared['epss_files_missing']} EPSS files missing ({', '.join(compared['epss_days_missing'][:5])}"
                f"{'...' if compared['epss_files_missing'] > 5 else ''}): their CVEs are left out of the comparison"))
        if metrics["epss_better"]:
            self.stdout.write("EPSS ranks the exploited CVEs better: it stays in the priority score (M2 is a benchmark)")
        if options["activate"]:
            self.stdout.write(f"{registered} is active. Score now: python manage.py score_m2")
        else:
            self.stdout.write("Not active: run again with --activate, or activate it in the admin (ML models)")
