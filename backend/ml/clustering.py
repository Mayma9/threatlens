"""Clusters of the threat groups (FR-25, US17): the active M3 version decides ThreatGroup.cluster_id."""

from __future__ import annotations

import joblib
from django.db import transaction

from cti.models import ThreatGroup

from .models import MLModel, MLTask
from .scoring import artifact_path

NAME = "m3-clustering"


def active_clustering() -> MLModel | None:
    return MLModel.objects.filter(task=MLTask.CLUSTERING, is_active=True).first()


@transaction.atomic
def apply_clusters(model: MLModel) -> int:
    """Writes the clusters of this version into the threat groups (the other groups get none); returns the groups clustered.

    The file of the version keeps its clusters by ATT&CK group id, so activating an older version in the admin
    brings its clusters back. A group added by ATT&CK after the version was made stays without cluster.
    """
    labels: dict[str, int] = joblib.load(artifact_path(model))["labels"]
    ThreatGroup.objects.exclude(cluster_id=None).update(cluster_id=None)
    by_cluster: dict[int, list[str]] = {}
    for group_id, cluster in labels.items():
        by_cluster.setdefault(cluster, []).append(group_id)
    return sum(ThreatGroup.objects.filter(group_id__in=groups).update(cluster_id=cluster)
               for cluster, groups in by_cluster.items())


def cluster_summary(model: MLModel | None) -> dict[int, dict]:
    """Size and signature techniques of each cluster of a version (from its metrics), by cluster number."""
    if model is None:
        return {}
    return {item["cluster"]: item for item in model.metrics.get("clusters", [])}
