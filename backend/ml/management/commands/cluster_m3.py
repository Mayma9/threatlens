"""Cluster the ATT&CK threat groups with model M3 (FR-25, US17) and register the result as a new version.

    python manage.py cluster_m3                  # new version, not used
    python manage.py cluster_m3 --activate       # new version, its clusters written to the threat groups
    python manage.py cluster_m3 --clusters 20    # force the number of clusters (default: best silhouette)

Needs the ATT&CK groups and techniques (run_pipeline --source attack). The clustering code is ml/m3.py; the
notebook ml/notebooks/m3_clustering.ipynb explains the choices with the same code. The file of the version
(ml/models/m3_clustering_v<N>.joblib, git-ignored) keeps the cluster of each group, its metrics go to
ml_mlmodel. Run it again after an ATT&CK release (about twice a year): new groups have no cluster until then.
"""

import joblib
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.utils import timezone

from cti.models import ThreatGroup
from ml import m3
from ml.clustering import NAME, apply_clusters
from ml.models import MLModel, MLTask

ALGORITHM = "Jaccard distance on the group x technique matrix + hierarchical clustering (complete linkage)"


class Command(BaseCommand):
    help = "Cluster the ATT&CK threat groups by shared techniques (model M3) and register a new model version."

    def add_arguments(self, parser):
        parser.add_argument("--activate", action="store_true", help="write the clusters of this version to the threat groups")
        parser.add_argument("--clusters", type=int, help="number of clusters (default: best silhouette score)")

    def handle(self, *args, **options):
        matrix = m3.load_matrix(connection)
        if matrix.empty:
            raise CommandError("No ATT&CK group with techniques: run the pipeline with --source attack first.")
        try:
            result = m3.fit(matrix, k=options["clusters"])
        except ValueError as exc:
            raise CommandError(str(exc)) from exc

        metrics = result.metrics
        metrics["groups_without_techniques"] = ThreatGroup.objects.count() - len(matrix)
        versions = MLModel.objects.filter(name=NAME).values_list("version", flat=True)
        version = str(max((int(v) for v in versions if v.isdigit()), default=0) + 1)
        folder = settings.ML_MODELS_DIR
        folder.mkdir(parents=True, exist_ok=True)
        artifact = f"m3_clustering_v{version}.joblib"
        joblib.dump({"labels": result.labels, "too_few_techniques": result.too_few_techniques}, folder / artifact)

        model = MLModel.objects.create(
            name=NAME, task=MLTask.CLUSTERING, version=version, artifact=artifact, metrics=metrics,
            algorithm=ALGORITHM, trained_at=timezone.now(),
        )
        not_clustered = metrics["groups_too_few_techniques"] + metrics["groups_without_techniques"]
        self.stdout.write(
            f"{model}: {metrics['n_clusters']} clusters of {metrics['groups_clustered']} groups "
            f"({not_clustered} not clustered: fewer than {m3.MIN_TECHNIQUES} techniques), "
            f"silhouette {metrics['silhouette']} (random matrices: {metrics['random_silhouette']})"
        )
        if options["activate"]:
            model.activate()
            written = apply_clusters(model)
            self.stdout.write(self.style.SUCCESS(f"{model} is active: cluster written for {written} threat groups"))
        else:
            self.stdout.write(f"{model} is not active: review its metrics and activate it in the admin "
                              "(Machine learning > ML models).")
