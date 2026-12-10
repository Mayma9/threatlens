"""Scoring (UC19): the active M1 version predicts the severity of the CVEs that have no CVSS score, and the
active M2 version gives the exploitation probability of the recent CVEs not yet in KEV (FR-24, a benchmark next
to EPSS)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import joblib
import pandas as pd
from django.conf import settings
from django.db import connection
from django.utils import timezone

from . import m1, m2
from .models import ExploitationPrediction, MLModel, MLTask, SeverityPrediction

BATCH_SIZE = 5000

# CVEs without any CVSS score (every provider and version) whose prediction by this model is missing
# or older than the last update of the record (the features come from the record).
TO_SCORE_SQL = """
SELECT v.id
FROM cti_vulnerability v
WHERE NOT EXISTS (SELECT 1 FROM cti_cvssmetric m WHERE m.vulnerability_id = v.id)
  AND (%(rescore)s OR NOT EXISTS (
        SELECT 1 FROM ml_severityprediction p
        WHERE p.vulnerability_id = v.id AND p.model_id = %(model)s
          AND p.created_at >= COALESCE(v.source_updated_at, '-infinity'::timestamptz)))
ORDER BY v.id
"""

# M2 scores the CVEs published in the last 180 days that are not in KEV yet (bounded volume: the others are
# either too old for the label horizon or already known as exploited), when the prediction of this model is
# missing or older than the last update of the record.
TO_SCORE_EXPLOITATION_SQL = """
SELECT v.id
FROM cti_vulnerability v
WHERE v.published_at >= %(since)s
  AND NOT EXISTS (SELECT 1 FROM cti_keventry k WHERE k.vulnerability_id = v.id)
  AND (%(rescore)s OR NOT EXISTS (
        SELECT 1 FROM ml_exploitationprediction p
        WHERE p.vulnerability_id = v.id AND p.model_id = %(model)s
          AND p.created_at >= COALESCE(v.source_updated_at, '-infinity'::timestamptz)))
ORDER BY v.id
"""


@dataclass
class ScoringResult:
    model: MLModel
    scored: int


def artifact_path(model: MLModel) -> Path:
    return Path(settings.ML_MODELS_DIR) / model.artifact


def active_severity_model() -> MLModel | None:
    return MLModel.objects.filter(task=MLTask.SEVERITY, is_active=True).first()


def score_severity(*, rescore: bool = False) -> ScoringResult | None:
    """Predicts the severity of the unscored CVEs with the active M1 version.

    Returns None when no M1 version is active. rescore=True predicts again every unscored CVE.
    """
    model = active_severity_model()
    if model is None:
        return None
    predictor = joblib.load(artifact_path(model))  # FileNotFoundError when the file is missing on this machine
    with connection.cursor() as cursor:
        cursor.execute(TO_SCORE_SQL, {"rescore": rescore, "model": model.pk})
        ids = [row[0] for row in cursor.fetchall()]

    for start in range(0, len(ids), BATCH_SIZE):
        data = m1.load_features(connection, ids[start:start + BATCH_SIZE])
        classes, confidences = predictor.predict(data)
        now = timezone.now()
        SeverityPrediction.objects.bulk_create(
            [
                SeverityPrediction(
                    model=model, vulnerability_id=vulnerability_id, created_at=now,
                    predicted_severity=str(severity), confidence=round(float(confidence), 4),
                )
                for vulnerability_id, severity, confidence in zip(data.id, classes, confidences)
            ],
            update_conflicts=True,
            unique_fields=["model", "vulnerability"],
            update_fields=["predicted_severity", "confidence", "created_at"],
        )
    return ScoringResult(model=model, scored=len(ids))


def active_exploitation_model() -> MLModel | None:
    return MLModel.objects.filter(task=MLTask.EXPLOITATION, is_active=True).first()


def score_exploitation(*, rescore: bool = False, now: datetime | None = None) -> ScoringResult | None:
    """Exploitation probability of the recent CVEs not in KEV with the active M2 version (FR-24).

    Each prediction stores the probability, the confidence (percentile among the test-period CVEs), the EPSS
    score of the CVE at that moment and the day of the CNA record used (publication date). Returns None when no
    M2 version is active. rescore=True scores again every CVE of the scope. EPSS stays in the priority score.
    """
    model = active_exploitation_model()
    if model is None:
        return None
    predictor = joblib.load(artifact_path(model))  # FileNotFoundError when the file is missing on this machine
    now = now or timezone.now()
    since = now - timedelta(days=getattr(predictor, "horizon_days", m2.HORIZON_DAYS))
    with connection.cursor() as cursor:
        cursor.execute(TO_SCORE_EXPLOITATION_SQL, {"since": since, "rescore": rescore, "model": model.pk})
        ids = [row[0] for row in cursor.fetchall()]

    for start in range(0, len(ids), BATCH_SIZE):
        data = m2.load_features(connection, ids[start:start + BATCH_SIZE])
        probabilities, confidences = predictor.predict(data)
        ExploitationPrediction.objects.bulk_create(
            [
                ExploitationPrediction(
                    model=model, vulnerability_id=vulnerability_id, created_at=now,
                    probability=round(float(probability), 6), confidence=round(float(confidence), 4),
                    epss_at_prediction=None if pd.isna(epss) else float(epss), feature_cutoff=published.date(),
                )
                for vulnerability_id, probability, confidence, epss, published in zip(
                    data.index, probabilities, confidences, data["epss_score"], data["published"])
            ],
            update_conflicts=True,
            unique_fields=["model", "vulnerability"],
            update_fields=["probability", "confidence", "epss_at_prediction", "feature_cutoff", "created_at"],
        )
    return ScoringResult(model=model, scored=len(ids))
