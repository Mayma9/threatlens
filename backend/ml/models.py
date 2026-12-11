"""Machine learning models and their predictions (class diagram 9.4, FR-26).

A model is trained by a command or a notebook (ml.m1), saved as a file in ml/models/ and registered here
with its metrics. Only the active version of a task is used for scoring; each prediction keeps the model
version and a confidence value.
"""

from django.db import models, transaction

from cti.models import Severity, Vulnerability


class MLTask(models.TextChoices):
    SEVERITY = "SEVERITY", "Severity (M1)"
    EXPLOITATION = "EXPLOITATION", "Exploitation (M2)"
    CLUSTERING = "CLUSTERING", "Clustering (M3)"
    CAMPAIGN = "CAMPAIGN", "Campaign alerts (M4)"


class MLModel(models.Model):
    name = models.CharField(max_length=50)  # e.g. "m1-severity"
    task = models.CharField(max_length=20, choices=MLTask.choices)
    version = models.CharField(max_length=20)  # "1", "2"... in training order
    algorithm = models.CharField(max_length=200)
    metrics = models.JSONField(default=dict)  # evaluation on the test period, settings, data periods
    artifact = models.CharField(max_length=200)  # file name in settings.ML_MODELS_DIR (git-ignored)
    trained_at = models.DateTimeField()
    is_active = models.BooleanField(default=False)

    class Meta:
        ordering = ["task", "-trained_at"]
        verbose_name = "ML model"
        constraints = [
            models.UniqueConstraint(fields=["name", "version"], name="uniq_ml_model_version"),
            models.UniqueConstraint(
                fields=["task"], condition=models.Q(is_active=True), name="one_active_model_per_task"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.name} v{self.version}"

    @transaction.atomic
    def activate(self) -> None:
        """Makes this version the one used for scoring; the other versions of the same task are deactivated."""
        MLModel.objects.filter(task=self.task, is_active=True).exclude(pk=self.pk).update(is_active=False)
        self.is_active = True
        self.save(update_fields=["is_active"])


class Prediction(models.Model):
    """Output of a model for one vulnerability (abstract, specialized by task)."""

    model = models.ForeignKey(MLModel, on_delete=models.CASCADE, related_name="%(class)ss")
    vulnerability = models.ForeignKey(Vulnerability, on_delete=models.CASCADE, related_name="%(class)ss")
    created_at = models.DateTimeField()
    confidence = models.FloatField()  # probability of the predicted class, 0-1

    class Meta:
        abstract = True


class SeverityPrediction(Prediction):
    """Severity predicted by M1 for a CVE without any CVSS score (FR-23). The CWE target was dropped (risk R4)."""

    predicted_severity = models.CharField(max_length=10, choices=Severity.choices)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["model", "vulnerability"], name="uniq_severity_prediction"),
            models.CheckConstraint(
                condition=models.Q(confidence__gte=0) & models.Q(confidence__lte=1), name="severity_confidence_0_1"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.vulnerability} {self.predicted_severity} ({self.model})"


class ExploitationPrediction(Prediction):
    """Probability given by M2 that a CVE enters the CISA KEV catalog within 180 days of its publication
    (FR-24, US13). A benchmark shown next to EPSS: EPSS stays in the priority score (FR-10).

    confidence: percentile of the probability among the CVEs of the test period (share of them that M2 scores
    lower), because max(p, 1 - p) is about 1 for almost every CVE with about 0.4 % positives.
    """

    probability = models.FloatField()  # 0-1
    epss_at_prediction = models.FloatField(null=True, blank=True)  # EPSS score of the CVE when it was scored
    feature_cutoff = models.DateField()  # the features come from the CNA record published on this day

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["model", "vulnerability"], name="uniq_exploitation_prediction"),
            models.CheckConstraint(
                condition=models.Q(probability__gte=0) & models.Q(probability__lte=1), name="exploitation_probability_0_1"
            ),
            models.CheckConstraint(
                condition=models.Q(confidence__gte=0) & models.Q(confidence__lte=1), name="exploitation_confidence_0_1"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.vulnerability} p={self.probability:.4f} ({self.model})"


class CampaignAlert(models.Model):
    """Campaign alert found by M4 (#26): consecutive days on which a malware family got many more new IOCs than
    usual on ThreatFox (spike days, see ml/m4.py). Counts only: no IOC value is stored or shown (risk R9).

    Written again at each pipeline run with the active M4 version (ml/campaigns.py): an episode can grow by a day
    and the counts of the last days can still change.
    """

    model = models.ForeignKey(MLModel, on_delete=models.CASCADE, related_name="campaign_alerts")
    family = models.CharField(max_length=200)  # malware name; its variants on several platforms are one family
    malpedia_ids = models.JSONField(default=list)  # Malpedia ids of the family, e.g. ["elf.mirai", "win.mirai"]
    platforms = models.JSONField(default=list)  # platforms of these ids, e.g. ["Linux", "Windows"]
    start_day = models.DateField()
    end_day = models.DateField()
    days = models.PositiveSmallIntegerField()  # spike days in the episode
    iocs = models.PositiveIntegerField()  # new IOCs of the family on its spike days
    peak_day = models.DateField()  # spike day with the highest score
    peak_iocs = models.PositiveIntegerField()
    peak_baseline = models.FloatField()  # median of the previous days, new IOCs a day
    peak_score = models.FloatField()
    threat_types = models.JSONField(default=dict)  # new IOCs on the spike days by threat type (jsonb: keys unordered)
    ioc_types = models.JSONField(default=dict)  # same, by IOC type
    detected_at = models.DateTimeField()

    class Meta:
        ordering = ["-iocs", "-peak_score"]
        constraints = [
            models.UniqueConstraint(fields=["model", "family", "start_day"], name="uniq_campaign_alert"),
        ]
        indexes = [models.Index(fields=["end_day"], name="ml_campaign_alert_end_day")]

    def __str__(self) -> str:
        return f"{self.family} {self.start_day} to {self.end_day} ({self.iocs} IOCs)"
