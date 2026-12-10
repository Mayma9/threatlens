"""Acceptance tests of US13 (#21): an exploitation probability (M2) compared with EPSS (FR-10, FR-24, FR-26).

Criterion 1: features frozen at publication, from the CNA record only (DatasetTests).
Criterion 2: time split with a gap, PR-AUC and precision@k against the EPSS score of the same date (M2CodeTests,
TrainTests, TrainCommandTests).
Criterion 3: each scored CVE stores an ExploitationPrediction with probability, model version, confidence,
epss_at_prediction and feature_cutoff (ScoringTests).
Criterion 4: EPSS stays an input of the priority score, M2 does not change it (ScoringTests).
"""

import gzip
import io
import json
import tempfile
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatch
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from django.conf import settings
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone as django_timezone

from accounts.models import Role
from accounts.tests.test_us01 import make_user
from alerts.priority import priority_score
from cti.models import (
    AffectedProduct,
    CVSSMetric,
    KEVEntry,
    Product,
    ScoreProvider,
    Vulnerability,
    VulnerabilityWeakness,
    Weakness,
)
from ml import m2
from ml.models import ExploitationPrediction, MLModel, MLTask
from ml.scoring import score_exploitation
from pipeline.models import RunStatus
from pipeline.services import ensure_sources, run_pipeline
from pipeline.tests.factories import cve_doc, write_bulk_zip
from pipeline.warehouse import refresh_warehouse

UTC = timezone.utc
# An exploited CVE and an ordinary one look different, so that a tiny model learns them
EXPLOITED = ("unauthenticated remote code execution in the vpn gateway appliance", "Gateway RCE",
             ("ivanti", "connect secure"), "CWE-78", "ivanti", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
ORDINARY = ("stored cross site scripting in the profile page of the plugin", "Plugin stored XSS",
            ("wpplugin", "forms"), "CWE-79", "wordfence", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4)
# Publication days of each period (train, validation, gap, test) and the KEV snapshot
PERIODS = {"train": datetime(2023, 3, 6, tzinfo=UTC), "validation": datetime(2024, 9, 2, tzinfo=UTC),
           "gap": datetime(2025, 3, 3, tzinfo=UTC), "test": datetime(2025, 9, 1, tzinfo=UTC)}  # Mondays
SNAPSHOT = date(2026, 6, 1)  # latest KEV addition: labels known for the CVEs published up to 2025-12-03
TINY_SETTINGS = [{"max_iter": 30, "learning_rate": 0.3, "min_samples_leaf": 2},
                 {"max_iter": 10, "learning_rate": 0.1, "min_samples_leaf": 2}]
TINY_FEATURES = {"min_df": 1, "svd_dims": 5}


def make_cve(cve_id, published, looks_exploited, kev_after_days=None, epss=None):
    """A CVE whose CNA record looks exploited or ordinary; kev_after_days: KEV addition after publication."""
    words, title, (vendor, name), cwe_id, assigner, vector, score = EXPLOITED if looks_exploited else ORDINARY
    vulnerability = Vulnerability.objects.create(
        cve_id=cve_id, description=f"{words} ({cve_id})", title=title, published_at=published, assigner=assigner,
        source_updated_at=published, epss_score=epss,
    )
    product, _ = Product.objects.get_or_create(vendor=vendor, name=name)
    AffectedProduct.objects.create(vulnerability=vulnerability, product=product)
    weakness, _ = Weakness.objects.get_or_create(cwe_id=cwe_id)
    VulnerabilityWeakness.objects.create(vulnerability=vulnerability, weakness=weakness, provider=ScoreProvider.CNA)
    CVSSMetric.objects.create(vulnerability=vulnerability, provider=ScoreProvider.CNA, version="3.1", base_score=score,
                              severity="CRITICAL" if score >= 9 else "MEDIUM", vector=vector)
    if kev_after_days is not None:
        KEVEntry.objects.create(vulnerability=vulnerability, date_added=(published + timedelta(days=kev_after_days)).date())
    return vulnerability


def training_set(per_period=12, exploited=4):
    """In each period, `per_period` CVEs: `exploited` of them look exploited and enter KEV 10 days later."""
    n = 0
    for period, day in PERIODS.items():
        for i in range(per_period):
            n += 1
            looks_exploited = i < exploited
            make_cve(f"CVE-2023-{n:04d}", day + timedelta(days=i), looks_exploited,
                     kev_after_days=10 if looks_exploited else None)
    # The KEV snapshot: an old CVE added on SNAPSHOT (outside the periods, published before 2022)
    make_cve("CVE-2019-0001", datetime(2019, 1, 7, tzinfo=UTC), True,
             kev_after_days=(SNAPSHOT - date(2019, 1, 7)).days)


def epss_stub(exploited_score=0.9, ordinary_score=0.01, missing=()):
    """EPSS of a day without files: the CVEs that look exploited get a high score. `missing`: days without file."""
    def scores_of(day):
        if day in missing:
            return None
        cves = Vulnerability.objects.values_list("cve_id", "assigner")
        return pd.Series({cve_id: exploited_score if assigner == "ivanti" else ordinary_score for cve_id, assigner in cves})
    return scores_of


def register_model(folder: Path, version="1", activate=True) -> MLModel:
    """Trains a tiny M2 on training_set() and registers it, like the train_m2 command."""
    data, snapshot = m2.load_labelled(connection)
    model, metrics = m2.train(data, snapshot=snapshot, settings_list=TINY_SETTINGS, epss_source=epss_stub(),
                              log=lambda message: None, **TINY_FEATURES)
    artifact = f"m2_exploitation_v{version}.joblib"
    joblib.dump(model, folder / artifact)
    registered = MLModel.objects.create(name="m2-exploitation", task=MLTask.EXPLOITATION, version=version,
                                        algorithm="test", metrics=metrics, artifact=artifact,
                                        trained_at=django_timezone.now())
    if activate:
        registered.activate()
    return registered


def write_epss_file(folder: Path, day: date, scores: dict) -> None:
    """A dated EPSS file as published by FIRST: a comment line, then cve,epss,percentile."""
    folder.mkdir(parents=True, exist_ok=True)
    lines = ["#model_version:v2025.03.14,score_date:%sT12:55:00Z" % day.isoformat(), "cve,epss,percentile"]
    lines += [f"{cve},{score},0.5" for cve, score in scores.items()]
    with gzip.open(folder / f"epss_scores-{day:%Y-%m-%d}.csv.gz", "wt", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")


class M2CodeTests(SimpleTestCase):
    """ml.m2 without the database."""

    def frame(self, rows):
        data = pd.DataFrame(rows, columns=["published", "kev_added"])
        data["published"] = pd.to_datetime(data["published"])
        data["kev_added"] = pd.to_datetime(data["kev_added"])
        return data

    def test_label_is_a_kev_addition_within_180_days(self):
        data = m2.add_label(self.frame([
            ("2024-01-10", "2024-01-20"),  # 10 days after: exploited
            ("2024-01-10", "2024-07-08"),  # day 180: still inside the horizon
            ("2024-01-10", "2024-07-09"),  # day 181: too late, label 0
            ("2024-01-10", "2023-12-01"),  # added before publication: counts
            ("2024-01-10", None),          # never added
        ]))
        self.assertEqual(data["label"].tolist(), [1, 1, 0, 1, 0])

    def test_split_is_time_based_with_an_unused_gap(self):
        data = self.frame([(day, None) for day in ("2023-05-01", "2024-08-01", "2025-02-01", "2025-08-01")])
        fit, valid, gap, test = m2.split(data, m2.VALID_FROM, m2.GAP_FROM, m2.TEST_FROM)
        self.assertEqual([len(part) for part in (fit, valid, gap, test)], [1, 1, 1, 1])
        self.assertLess(fit.published.max(), valid.published.min())
        self.assertLess(valid.published.max(), pd.Timestamp(m2.GAP_FROM))
        self.assertGreaterEqual(test.published.min(), pd.Timestamp(m2.TEST_FROM))

    def test_epss_of_the_sunday_after_publication(self):
        published = pd.Series(pd.to_datetime(["2025-09-01", "2025-09-06", "2025-09-07"]))  # Monday, Saturday, Sunday
        self.assertEqual(m2.sunday_after(published).dt.strftime("%Y-%m-%d").tolist(),
                         ["2025-09-07", "2025-09-07", "2025-09-14"])

    def test_exploitation_phrases_are_masked(self):
        raw = pd.DataFrame([{
            "id": 1, "cve_id": "CVE-2025-0001", "published": date(2025, 9, 1), "assigner": "ivanti", "title": "",
            "description": "This flaw is actively exploited in the wild (CISA KEV).", "epss_score": None,
            "kev_added": None, "cna_score": 9.8, "cna_version": "3.1", "cna_vector": "CVSS:3.1/AV:N/AC:L/PR:N",
            "vendors": ["ivanti"], "n_products": 1, "cwes": ["CWE-78"],
        }])
        data = m2.prepare(raw)
        self.assertTrue(data.loc[1, "has_exploitation_phrase"])
        for phrase in ("exploited", "wild", "CISA", "KEV"):
            self.assertNotIn(phrase.lower(), data.loc[1, "text"].lower())
        self.assertEqual((data.loc[1, "cvss_AV"], data.loc[1, "cvss_PR"], data.loc[1, "n_vendors"]), ("N", "N", 1.0))

    def test_no_leaking_column_is_a_feature(self):
        self.assertFalse(set(m2.LEAKING_COLUMNS) & set(m2.FEATURES))
        for column in m2.CATEGORICAL + m2.NUMERIC:
            self.assertNotRegex(column, r"epss|kev|nvd|adp|ssvc|effective|label")

    def test_pr_auc_and_precision_at_k(self):
        labels = np.array([1, 0, 1, 0, 0, 0])
        perfect = m2.evaluate(labels, [0.9, 0.1, 0.8, 0.2, 0.3, 0.05])
        self.assertEqual((perfect["pr_auc"], perfect["roc_auc"], perfect["cves"], perfect["positives"]), (1.0, 1.0, 6, 2))
        self.assertEqual(m2.precision_at(labels, [0.9, 0.1, 0.8, 0.2, 0.3, 0.05], 2), 1.0)
        self.assertEqual(m2.precision_at(labels, [0.1, 0.9, 0.2, 0.8, 0.3, 0.05], 2), 0.0)
        self.assertIsNone(m2.evaluate([0, 0, 0], [0.1, 0.2, 0.3])["pr_auc"])  # no exploited CVE: undefined

    def test_confidence_is_the_percentile_among_the_test_period(self):
        model = m2.ExploitationModel(features=None, classifier=None, reference=np.array([0.1, 0.2, 0.3, 0.4]))
        self.assertEqual(model.confidences([0.05, 0.25, 0.4, 0.9]).tolist(), [0.0, 0.5, 0.75, 1.0])
        self.assertEqual(m2.ExploitationModel(None, None).confidences([0.3]).tolist(), [0.5])  # no reference


class DatasetTests(TestCase):
    """Criterion 1: the features exist on the day of publication."""

    def test_features_come_from_the_cna_record_only(self):
        cve = make_cve("CVE-2025-0001", datetime(2025, 9, 1, tzinfo=UTC), True)
        other = make_cve("CVE-2025-0002", datetime(2025, 9, 2, tzinfo=UTC), False)
        before = m2.load_features(connection, [cve.pk])
        features = m2.Features(m2.load_features(connection, [cve.pk, other.pk]), **TINY_FEATURES)
        matrix = features.transform(before)
        # Later information: NVD and CISA ADP scores and CWEs, EPSS, KEV
        CVSSMetric.objects.create(vulnerability=cve, provider=ScoreProvider.NVD, version="3.1", base_score=5.0,
                                  severity="MEDIUM", vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
        weakness, _ = Weakness.objects.get_or_create(cwe_id="CWE-20")
        VulnerabilityWeakness.objects.create(vulnerability=cve, weakness=weakness, provider=ScoreProvider.CISA_ADP)
        Vulnerability.objects.filter(pk=cve.pk).update(epss_score=0.97, epss_percentile=0.999)
        KEVEntry.objects.create(vulnerability=cve, date_added=date(2025, 9, 10))
        after = m2.load_features(connection, [cve.pk])
        pd.testing.assert_frame_equal(features.transform(after), matrix)
        self.assertEqual((after.loc[cve.pk, "cna_score"], after.loc[cve.pk, "cwes"]), (9.8, ["CWE-78"]))
        self.assertEqual(after.loc[cve.pk, "epss_score"], 0.97)  # kept to be stored with the prediction only

    def test_only_cves_whose_horizon_is_over_are_labelled(self):
        training_set()
        make_cve("CVE-2026-0001", datetime(2026, 1, 5, tzinfo=UTC), True, kev_after_days=10)  # after 2025-12-03
        data, snapshot = m2.load_labelled(connection)
        self.assertEqual(snapshot, SNAPSHOT)
        self.assertNotIn("CVE-2026-0001", set(data.cve_id))
        self.assertNotIn("CVE-2019-0001", set(data.cve_id))  # published before 2022
        self.assertEqual((len(data), int(data.label.sum())), (48, 16))

    def test_no_kev_entry_means_no_label(self):
        with self.assertRaisesMessage(ValueError, "needs the CISA KEV catalog"):
            m2.load_labelled(connection)


class TrainTests(TestCase):
    """Criterion 2: M2 is measured on the test period against EPSS of the same date, on the same CVEs."""

    @classmethod
    def setUpTestData(cls):
        training_set()

    def train(self, **options):
        data, snapshot = m2.load_labelled(connection)
        return m2.train(data, snapshot=snapshot, settings_list=TINY_SETTINGS, log=lambda message: None,
                        **{"epss_source": epss_stub(), **TINY_FEATURES, **options})

    def test_metrics_compare_m2_with_epss_on_the_same_cves(self):
        model, metrics = self.train()
        self.assertEqual(metrics["sizes"], {"train": 12, "validation": 12, "gap": 12, "test": 12, "deployed_fit": 48})
        self.assertEqual(metrics["positives"], {"train": 4, "validation": 4, "gap": 4, "test": 4})
        self.assertEqual(metrics["pr_auc"], 1.0)  # the exploited CVEs have their own words
        compared = metrics["compared_with_epss"]
        self.assertEqual((compared["cves"], compared["positives"], compared["epss_files_missing"]), (12, 4, 0))
        for name in ("m2", "epss", "cna_cvss", "random"):
            self.assertEqual(set(compared[name]), {"cves", "positives", "pr_auc", "roc_auc", "precision_at_50",
                                                   "precision_at_100", "precision_at_500"})
        self.assertEqual(compared["epss"]["pr_auc"], 1.0)
        self.assertFalse(metrics["epss_better"])  # equal: EPSS is not better here
        self.assertEqual((metrics["kev_snapshot"], metrics["horizon_days"]), ("2026-06-01", 180))
        self.assertEqual(metrics["periods"]["gap_not_used"], f"{m2.GAP_FROM} to {m2.TEST_FROM}")
        self.assertEqual(metrics["exploitation_phrases_before_masking"], {"exploited": 0.0, "not_exploited": 0.0})
        self.assertEqual(len(model.reference), 12)  # test-period CVEs, for the confidence
        json.dumps(metrics)  # stored in a JSONField

    def test_cves_without_epss_file_are_left_out_of_the_comparison(self):
        _, metrics = self.train(epss_source=epss_stub(missing={date(2025, 9, 7)}))  # Sunday after 1-6 Sep
        compared = metrics["compared_with_epss"]
        self.assertEqual((compared["epss_files_missing"], compared["epss_days_missing"]), (1, ["2025-09-07"]))
        self.assertEqual(compared["cves"] + compared["cves_without_epss"], 12)
        self.assertEqual(compared["cves_without_epss"], 6)

    def test_without_any_epss_file_m2_is_still_measured(self):
        _, metrics = self.train(epss_source=epss_stub(missing={date(2025, 9, 7), date(2025, 9, 14)}))
        self.assertEqual(metrics["compared_with_epss"]["cves"], 0)
        self.assertNotIn("epss", metrics["compared_with_epss"])
        self.assertIsNone(metrics["epss_better"])
        self.assertEqual(metrics["pr_auc"], 1.0)

    def test_a_period_without_exploited_cve_is_refused(self):
        KEVEntry.objects.filter(vulnerability__published_at__year=2024).delete()  # validation period
        with self.assertRaisesMessage(ValueError, "The validation period has 12 CVEs and 0 exploited"):
            self.train()


class TrainCommandTests(TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.staging = Path(tempfile.mkdtemp())
        self.settings_override = override_settings(ML_MODELS_DIR=self.folder, STAGING_DIR=self.staging)
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)

    def test_train_m2_registers_a_version_compared_with_the_epss_files(self):
        training_set()
        test_cves = Vulnerability.objects.filter(published_at__gte=PERIODS["test"])
        scores = {cve.cve_id: (0.9 if cve.assigner == "ivanti" else 0.01) for cve in test_cves}
        write_epss_file(self.staging / "epss", date(2025, 9, 7), scores)  # one of the two Sundays
        out = io.StringIO()
        call_command("train_m2", "--activate", "--no-download", stdout=out)
        call_command("train_m2", "--no-download", stdout=io.StringIO())
        model = MLModel.objects.get(name="m2-exploitation", version="1")
        self.assertTrue(model.is_active)
        self.assertEqual((model.task, model.artifact), (MLTask.EXPLOITATION, "m2_exploitation_v1.joblib"))
        self.assertTrue((self.folder / "m2_exploitation_v1.joblib").exists())
        saved = json.loads((self.folder / "m2_exploitation_v1_metrics.json").read_text())
        self.assertEqual(saved["pr_auc"], model.metrics["pr_auc"])
        compared = model.metrics["compared_with_epss"]
        self.assertEqual((compared["cves"], compared["epss_days_missing"]), (6, ["2025-09-14"]))
        output = out.getvalue()
        self.assertIn("m2-exploitation v1 saved in ml/models/m2_exploitation_v1.joblib", output)
        self.assertIn("1 EPSS files missing (2025-09-14)", output)
        self.assertIn("is active. Score now: python manage.py score_m2", output)
        self.assertFalse(MLModel.objects.get(version="2").is_active)  # a new version is not active by default

    def test_without_kev_the_command_stops(self):
        with self.assertRaisesMessage(CommandError, "needs the CISA KEV catalog"):
            call_command("train_m2", "--no-download", stdout=io.StringIO())


class TrainOutputFilesTests(SimpleTestCase):
    """Each database numbers its own versions: the files of train_m2 must never be committed."""

    def test_model_and_metrics_files_are_git_ignored(self):
        lines = (settings.REPO_DIR / ".gitignore").read_text(encoding="utf-8").splitlines()
        patterns = [line.strip() for line in lines if line.strip() and not line.startswith(("#", "!"))]
        for name in ("m2_exploitation_v1.joblib", "m2_exploitation_v1_metrics.json", "m2_exploitation_v12_metrics.json"):
            self.assertTrue(any(fnmatch(f"ml/models/{name}", pattern) for pattern in patterns), name)


class ScoringTests(TestCase):
    """Criteria 3 and 4: what is stored for each scored CVE, and the priority score keeps EPSS."""

    NOW = datetime(2026, 6, 15, tzinfo=UTC)

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.settings_override = override_settings(ML_MODELS_DIR=self.folder)
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        training_set()
        self.model = register_model(self.folder)
        self.recent = make_cve("CVE-2026-1001", datetime(2026, 5, 4, tzinfo=UTC), True, epss=0.42)
        self.ordinary = make_cve("CVE-2026-1002", datetime(2026, 5, 5, tzinfo=UTC), False)
        self.in_kev = make_cve("CVE-2026-1003", datetime(2026, 5, 6, tzinfo=UTC), True, kev_after_days=3)
        self.too_old = make_cve("CVE-2025-1004", datetime(2025, 11, 3, tzinfo=UTC), True)  # more than 180 days

    def test_prediction_stores_probability_version_confidence_epss_and_cutoff(self):
        result = score_exploitation(now=self.NOW)
        self.assertEqual((result.model, result.scored), (self.model, 2))
        self.assertEqual(set(ExploitationPrediction.objects.values_list("vulnerability__cve_id", flat=True)),
                         {"CVE-2026-1001", "CVE-2026-1002"})  # recent and not in KEV
        prediction = ExploitationPrediction.objects.get(vulnerability=self.recent)
        self.assertEqual((prediction.model.version, prediction.created_at), ("1", self.NOW))
        self.assertEqual((prediction.epss_at_prediction, prediction.feature_cutoff), (0.42, date(2026, 5, 4)))
        self.assertTrue(0 <= prediction.probability <= 1 and 0 <= prediction.confidence <= 1)
        ordinary = ExploitationPrediction.objects.get(vulnerability=self.ordinary)
        self.assertIsNone(ordinary.epss_at_prediction)  # not in the EPSS file
        self.assertGreater(prediction.probability, ordinary.probability)  # looks like the exploited CVEs
        self.assertGreater(prediction.confidence, ordinary.confidence)

    def test_scoring_is_incremental(self):
        score_exploitation(now=self.NOW)
        self.assertEqual(score_exploitation(now=self.NOW).scored, 0)
        Vulnerability.objects.filter(pk=self.recent.pk).update(source_updated_at=self.NOW + timedelta(hours=1))
        self.assertEqual(score_exploitation(now=self.NOW + timedelta(hours=2)).scored, 1)  # updated record
        self.assertEqual(score_exploitation(rescore=True, now=self.NOW + timedelta(hours=3)).scored, 2)
        self.assertEqual(ExploitationPrediction.objects.count(), 2)

    def test_no_active_version_means_no_scoring(self):
        MLModel.objects.update(is_active=False)
        self.assertIsNone(score_exploitation(now=self.NOW))

    def test_priority_score_keeps_epss_and_ignores_m2(self):
        before = priority_score(self.recent, 4)
        score_exploitation(now=self.NOW)
        self.recent.refresh_from_db()
        self.assertEqual(priority_score(self.recent, 4), before)

    def test_score_m2_command(self):
        MLModel.objects.update(is_active=False)
        with self.assertRaisesMessage(CommandError, "No active M2 version"):
            call_command("score_m2", stdout=io.StringIO())
        self.model.activate()
        Vulnerability.objects.filter(pk=self.too_old.pk).update(published_at=django_timezone.now() - timedelta(days=30))
        out = io.StringIO()
        call_command("score_m2", stdout=out)
        self.assertIn("m2-exploitation v1: exploitation probability scored for 1 CVEs", out.getvalue())

    def test_warehouse_shows_the_probability_of_the_active_version(self):
        score_exploitation(now=self.NOW)
        ensure_sources()

        def probabilities():
            refresh_warehouse()
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT v.cve_id, f.exploit_probability
                    FROM dw.fact_vulnerability f JOIN dw.dim_vulnerability v USING (vuln_key)
                    WHERE v.cve_id LIKE 'CVE-2026-%%' ORDER BY v.cve_id
                """)
                return cursor.fetchall()

        expected = ExploitationPrediction.objects.get(vulnerability=self.recent).probability
        rows = probabilities()
        self.assertEqual([cve for cve, _ in rows], ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"])
        self.assertAlmostEqual(rows[0][1], expected)
        self.assertIsNone(rows[2][1])  # in KEV: not scored
        MLModel.objects.update(is_active=False)
        self.assertEqual([probability for _, probability in probabilities()], [None, None, None])


class PipelineScoringTests(TestCase):
    """The pipeline scores M2 after M1; a failure of M2 makes the run PARTIAL and keeps the loaded data."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.settings_override = override_settings(ML_MODELS_DIR=self.folder, STAGING_DIR=tempfile.mkdtemp())
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        published = (django_timezone.now() - timedelta(days=5)).strftime("%Y-%m-%dT10:00:00.000Z")
        self.bulk = write_bulk_zip(self.folder / "all_CVEs_at_midnight.zip", [
            cve_doc("CVE-2026-0201", published=published, updated=published, assigner="ivanti", cna_cwes=("CWE-78",),
                    description="unauthenticated remote code execution in the vpn gateway appliance",
                    affected=(("ivanti", "connect secure", "22.7"),)),
        ])

    def run_cve(self):
        out = io.StringIO()
        run = run_pipeline(sources=["cve"], local_file=str(self.bulk), stdout=out)
        return run, out.getvalue()

    def test_new_cve_gets_an_exploitation_probability(self):
        training_set()
        register_model(self.folder)
        run, output = self.run_cve()
        self.assertEqual(run.status, RunStatus.SUCCESS)
        self.assertIn("scoring: no active M1 version, skipped", output)
        self.assertIn("scoring: m2-exploitation v1 scored the exploitation probability of 1 CVEs", output)
        self.assertTrue(ExploitationPrediction.objects.filter(vulnerability__cve_id="CVE-2026-0201").exists())

    def test_without_active_m2_the_step_is_skipped(self):
        run, output = self.run_cve()
        self.assertEqual(run.status, RunStatus.SUCCESS)
        self.assertIn("scoring: no active M2 version, skipped (python manage.py train_m2 --activate)", output)

    def test_missing_m2_file_makes_the_run_partial(self):
        training_set()
        model = register_model(self.folder)
        (self.folder / model.artifact).unlink()
        run, output = self.run_cve()
        self.assertEqual(run.status, RunStatus.PARTIAL)
        self.assertIn("scoring: FAILED - FileNotFoundError", output)
        self.assertTrue(Vulnerability.objects.filter(cve_id="CVE-2026-0201").exists())  # loaded data kept


class ConsoleTests(TestCase):
    """FR-05: the CVE record shows the M2 probability next to EPSS, labeled as a benchmark."""

    def setUp(self):
        folder = Path(tempfile.mkdtemp())
        self.settings_override = override_settings(ML_MODELS_DIR=folder)
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        training_set()
        register_model(folder)
        make_cve("CVE-2026-1001", datetime(2026, 5, 4, tzinfo=UTC), True, epss=0.42)
        score_exploitation(now=datetime(2026, 6, 15, tzinfo=UTC))
        self.client.force_login(make_user("analyst", Role.ANALYST))

    def test_record_shows_the_m2_probability_next_to_epss(self):
        response = self.client.get(reverse("cti:detail", args=["CVE-2026-1001"]))
        prediction = ExploitationPrediction.objects.get()
        self.assertEqual(response.context["exploitation"], prediction)
        self.assertContains(response, "Model M2")
        self.assertContains(response, "Scored by m2-exploitation v1 on 15 Jun 2026")
        self.assertContains(response, "EPSS ranks exploited CVEs better and stays in the priority score")

    def test_record_without_prediction_has_no_m2_block(self):
        response = self.client.get(reverse("cti:detail", args=["CVE-2023-0001"]))  # old CVE: not scored
        self.assertIsNone(response.context["exploitation"])
        self.assertNotContains(response, "Model M2")
