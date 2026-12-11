"""Campaign alerts (M4, #26): episodes of spike days of new IOCs by malware family, with the active M4 version.

A version of M4 is a set of thresholds (ml/m4.py: Settings), registered by the command detect_m4 with its
evaluation on the ThreatFox history of that day; nothing is trained and there is no model file. The pipeline
detects the episodes again at each run on the whole history (counts only, risk R9): an episode can grow by a
day and the counts of the last days can still change. The alerts are replaced in one transaction, so a failure
leaves the previous ones in place. Only the alerts of the active version are kept.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.db import connection, transaction
from django.utils import timezone

from cti.models import Malware

from . import m4
from .models import CampaignAlert, MLModel, MLTask

NAME = "m4-campaigns"
ALGORITHM = "Robust baseline per malware family: median and MAD of the 14 previous days; no training"


@dataclass
class CampaignResult:
    model: MLModel
    alerts: int
    last_full_day: str | None  # last day scored (the day of the latest run is partial and left out)


def active_campaign_model() -> MLModel | None:
    return MLModel.objects.filter(task=MLTask.CAMPAIGN, is_active=True).first()


def settings_of(model: MLModel) -> m4.Settings:
    return m4.Settings.from_dict(model.metrics.get("settings", {}))


def run_detection(settings: m4.Settings) -> m4.Detection:
    counts, first, last = m4.load_counts(connection)
    return m4.detect(counts, first, last, settings)


def family_variants(families) -> dict[str, tuple[list[str], list[str]]]:
    """Malpedia ids and platforms of each family name, sorted."""
    variants: dict[str, tuple[set, set]] = {}
    for name, malpedia_id, category in Malware.objects.filter(name__in=set(families)).values_list(
            "name", "malpedia_id", "category"):
        ids, platforms = variants.setdefault(name, (set(), set()))
        ids.add(malpedia_id)
        if category:
            platforms.add(category)
    return {name: (sorted(ids), sorted(platforms)) for name, (ids, platforms) in variants.items()}


@transaction.atomic
def write_alerts(model: MLModel, detection: m4.Detection, now=None) -> int:
    """Replaces every campaign alert by the episodes of this detection."""
    now = now or timezone.now()
    variants = family_variants(detection.episodes["family"])
    CampaignAlert.objects.all().delete()
    alerts = CampaignAlert.objects.bulk_create(
        CampaignAlert(
            model=model, family=row.family, malpedia_ids=variants.get(row.family, ([], []))[0],
            platforms=variants.get(row.family, ([], []))[1], start_day=row.start, end_day=row.end, days=int(row.days),
            iocs=int(row.iocs), peak_day=row.peak_day, peak_iocs=int(row.peak_iocs),
            peak_baseline=float(row.peak_baseline), peak_score=float(row.peak_score),
            threat_types=row.threat_types, ioc_types=row.ioc_types, detected_at=now,
        )
        for row in detection.episodes.itertuples(index=False)
    )
    return len(alerts)


def detect_campaigns(model: MLModel | None = None, now=None) -> CampaignResult | None:
    """Campaign alerts of the given version (default: the active one); None when no M4 version is active."""
    model = model or active_campaign_model()
    if model is None:
        return None
    detection = run_detection(settings_of(model))
    written = write_alerts(model, detection, now)
    return CampaignResult(model=model, alerts=written, last_full_day=detection.metrics["history"]["last_full_day"])
