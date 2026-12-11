"""Acceptance tests of US18, M4 part (#26): campaign alerts on spikes of new IOCs by malware family."""

import io
import json
import tempfile
from datetime import date, datetime, timedelta, timezone as dt_timezone
from pathlib import Path
from unittest import mock

import pandas as pd
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from accounts.models import Role
from accounts.tests.test_us01 import make_user
from cti.models import Indicator, Malware
from ml import m4
from ml.campaigns import NAME
from ml.models import CampaignAlert, MLModel, MLTask
from pipeline.models import RunStatus
from pipeline.services import run_pipeline
from pipeline.tests.test_threatfox import answer, ioc

START = date(2026, 11, 8)  # partial first day of the history


def series_counts(per_family: dict[str, list[int]], threat_type: str = "payload_delivery",
                  ioc_type: str = "url") -> pd.DataFrame:
    """Counts as load_counts returns them: one list of daily new IOCs per family, from START."""
    rows = [
        {"day": pd.Timestamp(START + timedelta(days=i)), "family": family, "threat_type": threat_type,
         "ioc_type": ioc_type, "iocs": iocs}
        for family, values in per_family.items() for i, iocs in enumerate(values) if iocs
    ]
    return pd.DataFrame(rows, columns=["day", "family", "threat_type", "ioc_type", "iocs"])


def history_bounds(length: int) -> tuple[date, date]:
    return START, START + timedelta(days=length - 1)


def steady(days: int, value: int = 10) -> list[int]:
    return [value + (i % 3) - 1 for i in range(days)]  # 9, 10, 11, 9, 10, 11...


class M4CodeTests(SimpleTestCase):
    def test_the_partial_first_and_last_days_are_left_out(self):
        counts = series_counts({"VShell": [500] + steady(20) + [900]})
        daily = m4.daily_series(counts, *history_bounds(22))
        self.assertEqual(daily.index.min().date(), START + timedelta(days=1))
        self.assertEqual(len(daily), 20)
        self.assertNotIn(900, daily["VShell"].tolist())  # the last day, still being filled, is not scored

    def test_a_day_far_above_the_median_of_the_previous_days_is_a_spike(self):
        values = [0] + steady(20) + [200, 0]  # day 21 (index 21) is far above about 10 a day
        detection = m4.detect(series_counts({"VShell": values}), *history_bounds(len(values)))
        self.assertEqual(len(detection.spikes), 1)
        spike = detection.spikes.iloc[0]
        self.assertEqual(spike["day"].date(), START + timedelta(days=21))
        self.assertEqual(spike["baseline"], 10.0)
        # MAD of 9, 10, 11... around 10 is 1: score = (200 - 10) / (1.4826 x 1 + 1)
        self.assertAlmostEqual(spike["score"], round(190 / (1.4826 + 1), 1))

    def test_the_three_thresholds_must_all_be_met(self):
        too_few = [0] + [0] * 20 + [15, 0]  # far above 0, but fewer than 20 new IOCs
        too_low_ratio = [0] + [100] * 20 + [250, 0]  # score high (no spread), but only 2.5 x the baseline
        detection = m4.detect(series_counts({"VShell": too_few, "Mirai": too_low_ratio}), *history_bounds(23))
        self.assertTrue(detection.spikes.empty)
        self.assertEqual(detection.episodes.empty, True)

    def test_a_day_is_scored_only_with_enough_history(self):
        values = [0] + [10, 10, 10, 500] + steady(10) + [0]  # 3 previous days only before the big day
        detection = m4.detect(series_counts({"VShell": values}), *history_bounds(len(values)))
        self.assertTrue(detection.spikes.empty)
        self.assertEqual(detection.metrics["history"]["scored_days"], len(values) - 2 - m4.MIN_HISTORY)

    def test_consecutive_spike_days_form_one_episode_and_a_gap_starts_another(self):
        values = [0] + steady(20) + [200, 300, 10, 250, 0]
        detection = m4.detect(series_counts({"VShell": values}), *history_bounds(len(values)))
        self.assertEqual(len(detection.spikes), 3)
        episodes = detection.episodes
        self.assertEqual(len(episodes), 2)
        first = episodes.iloc[0]  # the most IOCs first
        self.assertEqual((first["start"], first["end"], first["days"], first["iocs"]),
                         (START + timedelta(days=21), START + timedelta(days=22), 2, 500))
        self.assertEqual(first["peak_day"], START + timedelta(days=22))
        self.assertEqual(detection.metrics["episodes"], 2)

    def test_an_episode_counts_its_iocs_by_threat_type_and_ioc_type(self):
        values = [0] + steady(20) + [200, 0]
        counts = pd.concat([
            series_counts({"VShell": values}),
            series_counts({"VShell": [0] * 21 + [40, 0]}, threat_type="botnet_cc", ioc_type="ip:port"),
        ])
        episode = m4.detect(counts, *history_bounds(len(values))).episodes.iloc[0]
        self.assertEqual(episode["iocs"], 240)
        self.assertEqual(episode["threat_types"], {"payload_delivery": 200, "botnet_cc": 40})
        self.assertEqual(list(episode["ioc_types"]), ["url", "ip:port"])  # the largest first

    def test_families_are_scored_separately(self):
        values = [0] + steady(20) + [200, 0]
        detection = m4.detect(series_counts({"VShell": values, "Mirai": [0] + [300] * 21 + [0]}), *history_bounds(23))
        self.assertEqual(detection.spikes["family"].tolist(), ["VShell"])  # Mirai is always at 300: no spike

    def test_metrics_give_the_volume_and_the_sensitivity_to_the_thresholds(self):
        values = [0] + steady(20) + [200, 30, 0]
        metrics = m4.detect(series_counts({"VShell": values}), *history_bounds(len(values))).metrics
        self.assertEqual(metrics["settings"], m4.Settings().as_dict())
        self.assertEqual(metrics["history"]["full_days"], len(values) - 2)
        self.assertEqual(metrics["episodes_per_week"], round(1 / ((len(values) - 2) / 7), 1))
        self.assertEqual(metrics["sensitivity"]["score_5_iocs_20"], {"spikes": 2, "episodes": 1})
        self.assertEqual(metrics["sensitivity"]["score_5_iocs_50"], {"spikes": 1, "episodes": 1})

    def test_no_history_gives_no_alert(self):
        detection = m4.detect(series_counts({}), None, None)
        self.assertTrue(detection.episodes.empty)
        self.assertEqual(detection.metrics["episodes"], 0)
        short = m4.detect(series_counts({"VShell": [5, 500]}), *history_bounds(2))  # only partial days
        self.assertTrue(short.episodes.empty)

    def test_settings_round_trip_and_ignore_unknown_keys(self):
        settings = m4.Settings(min_iocs=50)
        self.assertEqual(m4.Settings.from_dict({**settings.as_dict(), "other": 1}), settings)


class M4DataTests(TestCase):
    def test_only_counts_are_read_never_the_ioc_values(self):
        family = Malware.objects.create(malpedia_id="win.vshell", name="VShell")
        first_seen = datetime(2026, 12, 2, 10, tzinfo=dt_timezone.utc)
        for n, (malware, threat_type) in enumerate([(family, "payload_delivery"), (family, "payload_delivery"),
                                                    (family, "botnet_cc"), (None, "payload_delivery")]):
            Indicator.objects.create(threatfox_id=n, value=f"http://example.invalid/{n}", ioc_type="url",
                                     threat_type=threat_type, malware=malware, confidence=100,
                                     first_seen=first_seen + timedelta(days=n))
        counts, first, last = m4.load_counts(connection)
        self.assertNotIn("value", counts.columns)  # risk R9
        self.assertEqual(counts["iocs"].sum(), 3)  # the IOC without a family is not counted
        self.assertEqual((first, last), (date(2026, 12, 2), date(2026, 12, 5)))  # bounds include it


FIRST_SEEN = datetime(2026, 11, 8, 12, tzinfo=dt_timezone.utc)
SPIKE_DAY = date(2026, 11, 29)  # day 21 of the history
WITH_SPIKE = [5] + steady(20) + [200, 5]  # partial first and last days are not empty: they bound the history
QUIET = [10] * 23


PLATFORMS = {"win": "Windows", "elf": "Linux"}


def load_history(per_family: dict[str, list[int]]) -> dict[str, Malware]:
    """IOCs in the database: per Malpedia id (win.vshell: name Vshell, platform Windows), new IOCs per day from
    8 Nov 2026 at noon UTC. The values are documentation addresses, never read by M4 (R9)."""
    families = {name: Malware.objects.create(malpedia_id=name, name=name.split(".")[-1].title(),
                                             category=PLATFORMS[name.split(".")[0]]) for name in per_family}
    rows = []
    for name, values in per_family.items():
        for day, count in enumerate(values):
            for _ in range(count):
                rows.append(Indicator(threatfox_id=len(rows) + 1, value=f"198.51.100.{len(rows) % 250}:443",
                                      ioc_type="ip:port", threat_type="botnet_cc", malware=families[name],
                                      confidence=75, first_seen=FIRST_SEEN + timedelta(days=day)))
    Indicator.objects.bulk_create(rows)
    return families


def detect_m4(*args) -> str:
    out = io.StringIO()
    call_command("detect_m4", *args, stdout=out)
    return out.getvalue()


class DetectM4CommandTests(TestCase):
    def test_a_version_is_registered_with_its_evaluation_and_is_not_active(self):
        load_history({"win.vshell": WITH_SPIKE, "elf.mirai": QUIET})
        out = detect_m4()
        version = MLModel.objects.get(name=NAME)
        self.assertEqual((version.task, version.version, version.artifact, version.is_active),
                         (MLTask.CAMPAIGN, "1", "", False))
        self.assertEqual(version.metrics["settings"], m4.Settings().as_dict())
        self.assertEqual((version.metrics["spikes"], version.metrics["episodes"]), (1, 1))
        self.assertIn("1 campaign alerts", out)
        self.assertIn(f"Vshell: {SPIKE_DAY} to {SPIKE_DAY}, 200 new IOCs", out)
        self.assertFalse(CampaignAlert.objects.exists())  # not active: nothing written

    def test_activate_writes_the_campaign_alerts(self):
        load_history({"win.vshell": WITH_SPIKE, "elf.mirai": QUIET})
        detect_m4("--activate")
        version = MLModel.objects.get(name=NAME)
        self.assertTrue(version.is_active)
        alert = CampaignAlert.objects.get()
        self.assertEqual((alert.model, alert.family, alert.start_day, alert.end_day, alert.days, alert.iocs),
                         (version, "Vshell", SPIKE_DAY, SPIKE_DAY, 1, 200))
        self.assertEqual((alert.malpedia_ids, alert.platforms), (["win.vshell"], ["Windows"]))
        self.assertEqual((alert.peak_day, alert.peak_iocs, alert.peak_baseline), (SPIKE_DAY, 200, 10.0))
        self.assertEqual((alert.threat_types, alert.ioc_types), ({"botnet_cc": 200}, {"ip:port": 200}))

    def test_the_platform_variants_of_a_family_are_one_series(self):
        half = [3] + [3] * 20 + [15, 3]  # 15 new IOCs on each platform: fewer than 20, no spike alone
        load_history({"win.mirai": half, "elf.mirai": half})
        detect_m4("--activate")
        alert = CampaignAlert.objects.get()  # 30 new IOCs for Mirai against 6 a day
        self.assertEqual((alert.family, alert.iocs, alert.peak_baseline), ("Mirai", 30, 6.0))
        self.assertEqual((alert.malpedia_ids, alert.platforms), (["elf.mirai", "win.mirai"], ["Linux", "Windows"]))

    def test_a_stricter_version_is_kept_but_not_used(self):
        load_history({"win.vshell": WITH_SPIKE})
        detect_m4("--activate")
        detect_m4("--min-iocs", "500")
        v2 = MLModel.objects.get(name=NAME, version="2")
        self.assertFalse(v2.is_active)
        self.assertEqual((v2.metrics["settings"]["min_iocs"], v2.metrics["episodes"]), (500, 0))
        self.assertEqual(CampaignAlert.objects.get().model.version, "1")  # the alerts of the active version stay

    def test_refresh_writes_the_alerts_again_with_the_active_version(self):
        load_history({"win.vshell": WITH_SPIKE})
        with self.assertRaisesMessage(CommandError, "detect_m4 --activate"):
            detect_m4("--refresh")
        detect_m4("--activate")
        CampaignAlert.objects.all().delete()
        self.assertIn("m4-campaigns v1: 1 campaign alerts, days up to 2026-11-29", detect_m4("--refresh"))
        self.assertEqual(CampaignAlert.objects.count(), 1)
        self.assertEqual(MLModel.objects.filter(name=NAME).count(), 1)  # no new version

    def test_without_enough_history_the_command_explains_what_to_run(self):
        load_history({"win.vshell": [5] * 6})
        with self.assertRaisesMessage(CommandError, "--source threatfox"):
            detect_m4()
        self.assertFalse(MLModel.objects.exists())


class CampaignAdminTests(TestCase):
    def test_activating_an_m4_version_in_the_admin_writes_its_alerts(self):
        load_history({"win.vshell": WITH_SPIKE})
        detect_m4()
        admin = make_user("admin", Role.ADMIN, is_superuser=True)
        self.client.force_login(admin)
        self.assertContains(self.client.get("/admin/ml/mlmodel/"), "campaign alerts a week")
        version = MLModel.objects.get(name=NAME)
        response = self.client.post("/admin/ml/mlmodel/",
                                    {"action": "activate_version", "_selected_action": [version.pk]}, follow=True)
        self.assertContains(response, "Its campaign alerts are written (1 alerts)")  # no model file needed
        self.assertEqual(CampaignAlert.objects.count(), 1)
        page = self.client.get(f"/admin/ml/mlmodel/{version.pk}/change/")
        self.assertContains(page, "Campaign alerts a week")
        self.assertContains(page, "Minimum new IOCs of a spike")


class CampaignPipelineTests(TestCase):
    def setUp(self):
        staging = override_settings(STAGING_DIR=tempfile.mkdtemp())
        staging.enable()
        self.addCleanup(staging.disable)
        self.folder = Path(tempfile.mkdtemp())
        load_history({"win.vshell": WITH_SPIKE})

    def run_threatfox(self):
        """A run that loads one more IOC, first seen 3 days after the end of the history."""
        path = self.folder / "threatfox.json"
        item = ioc(900001, "203.0.113.7:443", malware="win.vshell", printable="Vshell",
                   first_seen="2026-12-03 08:00:00 UTC")
        path.write_text(json.dumps(answer([item])), encoding="utf-8")
        out = io.StringIO()
        return run_pipeline(sources=["threatfox"], local_file=str(path), stdout=out), out.getvalue()

    def test_each_run_writes_the_campaign_alerts_again(self):
        detect_m4("--activate")
        CampaignAlert.objects.all().delete()
        run, out = self.run_threatfox()
        self.assertEqual(run.status, RunStatus.SUCCESS)
        self.assertIn("campaign alerts: m4-campaigns v1 found 1 episodes, days up to 2026-12-02", out)
        self.assertEqual(CampaignAlert.objects.get().start_day, SPIKE_DAY)

    def test_without_an_active_version_the_step_is_skipped(self):
        run, out = self.run_threatfox()
        self.assertEqual(run.status, RunStatus.SUCCESS)
        self.assertIn("campaign alerts: no active M4 version, skipped", out)

    def test_a_failure_makes_the_run_partial_and_keeps_the_previous_alerts(self):
        detect_m4("--activate")
        with mock.patch("pipeline.services.detect_campaigns", side_effect=RuntimeError("database gone")):
            run, out = self.run_threatfox()
        self.assertEqual(run.status, RunStatus.PARTIAL)
        self.assertIn("campaign alerts: FAILED - RuntimeError: database gone", out)
        self.assertEqual(CampaignAlert.objects.count(), 1)


class CampaignPageTests(TestCase):
    URL = "/campaigns/"

    @classmethod
    def setUpTestData(cls):
        cls.analyst = make_user("analyst", Role.ANALYST)
        cls.model = MLModel.objects.create(
            name=NAME, task=MLTask.CAMPAIGN, version="1", artifact="", algorithm="test", is_active=True,
            metrics={"settings": m4.Settings().as_dict(), "episodes": 3}, trained_at=timezone.now())
        today = timezone.now().date()

        def alert(family, iocs, days_ago, threat_types, ioc_types, platforms=("Windows",)):
            end = today - timedelta(days=days_ago)
            return CampaignAlert.objects.create(
                model=cls.model, family=family, malpedia_ids=[], platforms=list(platforms), start_day=end, end_day=end,
                days=1, iocs=iocs, peak_day=end, peak_iocs=iocs, peak_baseline=14.0, peak_score=50.0,
                threat_types=threat_types, ioc_types=ioc_types, detected_at=timezone.now())

        alert("VShell", 2083, 2, {"payload": 311, "botnet_cc": 46, "payload_delivery": 1726},
              {"url": 1726, "sha256_hash": 249})
        alert("IClickFix", 521, 5, {"payload_delivery": 521}, {"url": 521})
        alert("Mirai", 427, 40, {"botnet_cc": 427}, {"ip:port": 427}, platforms=("Linux", "Windows"))
        family = Malware.objects.create(malpedia_id="win.vshell", name="VShell")
        Indicator.objects.create(threatfox_id=1, value="203.0.113.99:443", ioc_type="ip:port", threat_type="botnet_cc",
                                 malware=family, confidence=75, first_seen=timezone.now())

    def setUp(self):
        self.client.force_login(self.analyst)

    def families(self, response) -> list[str]:
        return [row[0].family for row in response.context["rows"]]

    def test_analysts_and_cisos_see_the_page_admins_do_not(self):
        self.assertContains(self.client.get("/"), 'href="/campaigns/"')
        self.client.force_login(make_user("ciso", Role.CISO))
        self.assertEqual(self.client.get(self.URL).status_code, 200)
        self.client.force_login(make_user("admin", Role.ADMIN))
        self.assertEqual(self.client.get(self.URL).status_code, 403)

    def test_alerts_of_the_last_30_days_the_most_new_iocs_first(self):
        response = self.client.get(self.URL)
        self.assertEqual(self.families(response), ["VShell", "IClickFix"])  # Mirai ended 40 days ago
        self.assertContains(response, "2,083")
        self.assertContains(response, "payload delivery 1,726")  # the two largest threat types only
        self.assertNotContains(response, "botnet C&amp;C 46")
        self.assertContains(response, "m4-campaigns v1")

    def test_period_and_family_filters(self):
        self.assertEqual(self.families(self.client.get(self.URL, {"period": "7"})), ["VShell", "IClickFix"])
        self.assertEqual(self.families(self.client.get(self.URL, {"period": "all"})), ["VShell", "IClickFix", "Mirai"])
        response = self.client.get(self.URL, {"period": "all", "q": "mir"})
        self.assertEqual(self.families(response), ["Mirai"])
        self.assertContains(response, "Linux, Windows")
        self.assertEqual(self.families(self.client.get(self.URL, {"period": "unknown"})), ["VShell", "IClickFix"])

    def test_the_ioc_values_are_never_shown(self):
        self.assertNotContains(self.client.get(self.URL, {"period": "all"}), "203.0.113.99")  # risk R9

    def test_without_an_active_version_the_page_says_what_to_run(self):
        CampaignAlert.objects.all().delete()
        self.model.is_active = False
        self.model.save()
        response = self.client.get(self.URL)
        self.assertContains(response, "detect_m4 --activate")
        self.assertContains(response, "No campaign alert")
