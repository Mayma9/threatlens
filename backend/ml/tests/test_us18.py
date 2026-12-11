"""Acceptance tests of US18, M4 part (#26): campaign alerts on spikes of new IOCs by malware family."""

from datetime import date, datetime, timedelta, timezone as dt_timezone

import pandas as pd
from django.db import connection
from django.test import SimpleTestCase, TestCase

from cti.models import Indicator, Malware
from ml import m4

START = date(2026, 11, 8)  # partial first day of the history


def series_counts(per_family: dict[int, list[int]], threat_type: str = "payload_delivery",
                  ioc_type: str = "url") -> pd.DataFrame:
    """Counts as load_counts returns them: one list of daily new IOCs per family, from START."""
    rows = [
        {"day": pd.Timestamp(START + timedelta(days=i)), "malware_id": family, "threat_type": threat_type,
         "ioc_type": ioc_type, "iocs": iocs}
        for family, values in per_family.items() for i, iocs in enumerate(values) if iocs
    ]
    return pd.DataFrame(rows, columns=["day", "malware_id", "threat_type", "ioc_type", "iocs"])


def history_bounds(length: int) -> tuple[date, date]:
    return START, START + timedelta(days=length - 1)


def steady(days: int, value: int = 10) -> list[int]:
    return [value + (i % 3) - 1 for i in range(days)]  # 9, 10, 11, 9, 10, 11...


class M4CodeTests(SimpleTestCase):
    def test_the_partial_first_and_last_days_are_left_out(self):
        counts = series_counts({1: [500] + steady(20) + [900]})
        daily = m4.daily_series(counts, *history_bounds(22))
        self.assertEqual(daily.index.min().date(), START + timedelta(days=1))
        self.assertEqual(len(daily), 20)
        self.assertNotIn(900, daily[1].tolist())  # the last day, still being filled, is not scored

    def test_a_day_far_above_the_median_of_the_previous_days_is_a_spike(self):
        values = [0] + steady(20) + [200, 0]  # day 21 (index 21) is far above about 10 a day
        detection = m4.detect(series_counts({1: values}), *history_bounds(len(values)))
        self.assertEqual(len(detection.spikes), 1)
        spike = detection.spikes.iloc[0]
        self.assertEqual(spike["day"].date(), START + timedelta(days=21))
        self.assertEqual(spike["baseline"], 10.0)
        # MAD of 9, 10, 11... around 10 is 1: score = (200 - 10) / (1.4826 x 1 + 1)
        self.assertAlmostEqual(spike["score"], round(190 / (1.4826 + 1), 1))

    def test_the_three_thresholds_must_all_be_met(self):
        too_few = [0] + [0] * 20 + [15, 0]  # far above 0, but fewer than 20 new IOCs
        too_low_ratio = [0] + [100] * 20 + [250, 0]  # score high (no spread), but only 2.5 x the baseline
        detection = m4.detect(series_counts({1: too_few, 2: too_low_ratio}), *history_bounds(23))
        self.assertTrue(detection.spikes.empty)
        self.assertEqual(detection.episodes.empty, True)

    def test_a_day_is_scored_only_with_enough_history(self):
        values = [0] + [10, 10, 10, 500] + steady(10) + [0]  # 3 previous days only before the big day
        detection = m4.detect(series_counts({1: values}), *history_bounds(len(values)))
        self.assertTrue(detection.spikes.empty)
        self.assertEqual(detection.metrics["history"]["scored_days"], len(values) - 2 - m4.MIN_HISTORY)

    def test_consecutive_spike_days_form_one_episode_and_a_gap_starts_another(self):
        values = [0] + steady(20) + [200, 300, 10, 250, 0]
        detection = m4.detect(series_counts({1: values}), *history_bounds(len(values)))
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
            series_counts({1: values}),
            series_counts({1: [0] * 21 + [40, 0]}, threat_type="botnet_cc", ioc_type="ip:port"),
        ])
        episode = m4.detect(counts, *history_bounds(len(values))).episodes.iloc[0]
        self.assertEqual(episode["iocs"], 240)
        self.assertEqual(episode["threat_types"], {"payload_delivery": 200, "botnet_cc": 40})
        self.assertEqual(list(episode["ioc_types"]), ["url", "ip:port"])  # the largest first

    def test_families_are_scored_separately(self):
        values = [0] + steady(20) + [200, 0]
        detection = m4.detect(series_counts({1: values, 2: [0] + [300] * 21 + [0]}), *history_bounds(23))
        self.assertEqual(detection.spikes["malware_id"].tolist(), [1])  # family 2 is always at 300: no spike

    def test_metrics_give_the_volume_and_the_sensitivity_to_the_thresholds(self):
        values = [0] + steady(20) + [200, 30, 0]
        metrics = m4.detect(series_counts({1: values}), *history_bounds(len(values))).metrics
        self.assertEqual(metrics["settings"], m4.Settings().as_dict())
        self.assertEqual(metrics["history"]["full_days"], len(values) - 2)
        self.assertEqual(metrics["episodes_per_week"], round(1 / ((len(values) - 2) / 7), 1))
        self.assertEqual(metrics["sensitivity"]["score_5_iocs_20"], {"spikes": 2, "episodes": 1})
        self.assertEqual(metrics["sensitivity"]["score_5_iocs_50"], {"spikes": 1, "episodes": 1})

    def test_no_history_gives_no_alert(self):
        detection = m4.detect(series_counts({}), None, None)
        self.assertTrue(detection.episodes.empty)
        self.assertEqual(detection.metrics["episodes"], 0)
        short = m4.detect(series_counts({1: [5, 500]}), *history_bounds(2))  # only partial days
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
