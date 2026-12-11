"""Model M4 (#26): campaign alerts on spikes of new IOCs by malware family.

Plain pandas / numpy code without Django, shared by the command detect_m4 and the pipeline (Django database
connection) and usable from a notebook (psycopg connection). The method is the one of the prototype notebook
ml/notebooks/m4_ioc_spikes_prototype.ipynb.

Data: the IOCs published by abuse.ch ThreatFox (cti_indicator), counted by first-seen day (UTC), malware family,
threat type and IOC type. Only counts are read: no IOC value is loaded or shown (risk R9).
  - A family is a malware name: its Malpedia ids on several platforms (elf.mirai, win.mirai) are one series, as in
    the prototype, because a campaign of a family often spreads on several platforms.
  - IOCs without a family cannot raise an alert: there is no family to name.
  - ThreatFox returns the IOCs first seen in the last 7 days, so the history starts one week before the first
    pipeline run and grows with each run. The first day of the history (start of the first 7-day window) and the
    last day (the day of the latest run, still being filled) are partial: both are left out.

Method, for each family and full day:
  - baseline = median of the WINDOW previous days (at least MIN_HISTORY days of history), robust to an earlier spike;
  - spread = median absolute deviation (MAD) of the same days;
  - score = (new IOCs of the day - baseline) / (1.4826 x spread + 1). The factor 1.4826 makes the MAD comparable
    to a standard deviation; the + 1 avoids a division by zero for rare families, which are often at 0.
A day is a spike when score >= min_score, new IOCs >= min_iocs and new IOCs >= min_ratio x baseline.
Consecutive spike days of the same family form an episode: one campaign alert.

Nothing is trained: the settings are the model. There is no list of known campaigns, so no precision can be
measured; the evaluation counts the spikes and episodes and how they change with the thresholds.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, timedelta

import numpy as np
import pandas as pd

WINDOW = 14  # previous days of the baseline
MIN_HISTORY = 7  # a day is scored when at least this many previous full days exist
MAD_TO_STD = 1.4826
SENSITIVITY_SCORES = (3, 4, 5, 8)
SENSITIVITY_IOCS = (10, 20, 50)

COUNTS_SQL = """
SELECT (i.first_seen AT TIME ZONE 'UTC')::date AS day, m.name AS family, i.threat_type, i.ioc_type, count(*) AS iocs
FROM cti_indicator i
JOIN cti_malware m ON m.id = i.malware_id
GROUP BY 1, 2, 3, 4
"""
# All IOCs, with or without a family: the partial first and last days are the same for every family
HISTORY_SQL = """
SELECT min((first_seen AT TIME ZONE 'UTC')::date), max((first_seen AT TIME ZONE 'UTC')::date) FROM cti_indicator
"""

EPISODE_COLUMNS = ["family", "start", "end", "days", "iocs", "peak_day", "peak_iocs", "peak_baseline",
                   "peak_score", "threat_types", "ioc_types"]
SPIKE_COLUMNS = ["day", "family", "iocs", "baseline", "score"]


@dataclass(frozen=True)
class Settings:
    """Thresholds of a spike, stored with the model version (FR-26)."""

    min_score: float = 5.0
    min_iocs: int = 20
    min_ratio: float = 3.0
    window: int = WINDOW
    min_history: int = MIN_HISTORY

    def as_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, values: dict) -> "Settings":
        return cls(**{key: values[key] for key in cls.__dataclass_fields__ if key in values})


@dataclass
class Detection:
    daily: pd.DataFrame  # full day x family, new IOCs
    spikes: pd.DataFrame  # SPIKE_COLUMNS
    episodes: pd.DataFrame  # EPISODE_COLUMNS, the most IOCs first
    metrics: dict


def query(connection, sql: str, params=None) -> pd.DataFrame:
    """Runs a query on a DB-API connection (Django or psycopg) and returns a DataFrame."""
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        columns = [column[0] for column in cursor.description]
        return pd.DataFrame(cursor.fetchall(), columns=columns)


def load_counts(connection) -> tuple[pd.DataFrame, date | None, date | None]:
    """New IOCs by day, family, threat type and IOC type (counts only, R9), and the first and last day of the
    history (None, None when no IOC is loaded)."""
    counts = query(connection, COUNTS_SQL)
    first, last = query(connection, HISTORY_SQL).iloc[0]
    if counts.empty:
        counts = pd.DataFrame(columns=["day", "family", "threat_type", "ioc_type", "iocs"])
    counts["day"] = pd.to_datetime(counts["day"])
    counts["iocs"] = counts["iocs"].astype(int)
    return counts, first, last


def daily_series(counts: pd.DataFrame, first: date | None, last: date | None) -> pd.DataFrame:
    """New IOCs per full day (rows, every day between the partial first and last days) and family (columns)."""
    if first is None or last is None or (last - first).days < 2:
        return pd.DataFrame(dtype=int)
    days = pd.date_range(pd.Timestamp(first) + timedelta(days=1), pd.Timestamp(last) - timedelta(days=1))
    kept = counts[counts["day"].isin(days)]
    if kept.empty:
        return pd.DataFrame(index=days, dtype=int)
    daily = kept.pivot_table(index="day", columns="family", values="iocs", aggfunc="sum", fill_value=0)
    return daily.reindex(days, fill_value=0).astype(int)


def scores(daily: pd.DataFrame, settings: Settings) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Baseline (median of the previous days) and score of each day and family; NaN before MIN_HISTORY days."""
    values = daily.to_numpy(dtype=float)
    baseline = np.full(values.shape, np.nan)
    spread = np.full(values.shape, np.nan)
    for t in range(len(values)):
        past = values[max(0, t - settings.window):t]
        if len(past) >= settings.min_history:
            median = np.median(past, axis=0)
            baseline[t] = median
            spread[t] = np.median(np.abs(past - median), axis=0)
    score = (values - baseline) / (MAD_TO_STD * spread + 1)
    frame = lambda array: pd.DataFrame(array, index=daily.index, columns=daily.columns)  # noqa: E731
    return frame(baseline), frame(score)


def find_spikes(daily: pd.DataFrame, baseline: pd.DataFrame, score: pd.DataFrame, settings: Settings) -> pd.DataFrame:
    """Days far above the baseline of their family, with enough new IOCs."""
    if daily.empty:
        return pd.DataFrame(columns=SPIKE_COLUMNS)
    found = (score >= settings.min_score) & (daily >= settings.min_iocs) & (daily >= settings.min_ratio * baseline)
    found = found.stack()
    found = found[found].index.to_frame(index=False, name=["day", "family"])
    if found.empty:
        return pd.DataFrame(columns=SPIKE_COLUMNS)
    found["iocs"] = [int(daily.at[d, m]) for d, m in zip(found["day"], found["family"])]
    found["baseline"] = [float(baseline.at[d, m]) for d, m in zip(found["day"], found["family"])]
    found["score"] = [round(float(score.at[d, m]), 1) for d, m in zip(found["day"], found["family"])]
    return found.sort_values(["family", "day"]).reset_index(drop=True)


def breakdown(counts: pd.DataFrame, family: str, days, column: str) -> dict:
    """New IOCs of a family on some days by threat type or IOC type, the largest first."""
    part = counts[(counts["family"] == family) & counts["day"].isin(days)]
    totals = part.groupby(column)["iocs"].sum().sort_values(ascending=False)
    return {str(key): int(value) for key, value in totals.items()}


def episode_numbers(spikes: pd.DataFrame) -> pd.Series:
    """Number of the episode of each spike (spikes sorted by family and day): a new family or a gap of a day or
    more starts a new episode."""
    new_family = spikes["family"] != spikes["family"].shift()
    return (new_family | (spikes["day"].diff() != pd.Timedelta(days=1))).cumsum()


def find_episodes(spikes: pd.DataFrame, counts: pd.DataFrame) -> pd.DataFrame:
    """Consecutive spike days of the same family, one row per episode, the most IOCs first."""
    if spikes.empty:
        return pd.DataFrame(columns=EPISODE_COLUMNS)
    spikes = spikes.sort_values(["family", "day"])
    rows = []
    for _, part in spikes.groupby(episode_numbers(spikes)):
        peak = part.loc[part["score"].idxmax()]
        family = part["family"].iloc[0]
        rows.append({
            "family": family,
            "start": part["day"].min().date(),
            "end": part["day"].max().date(),
            "days": len(part),
            "iocs": int(part["iocs"].sum()),
            "peak_day": peak["day"].date(),
            "peak_iocs": int(peak["iocs"]),
            "peak_baseline": float(peak["baseline"]),
            "peak_score": float(peak["score"]),
            "threat_types": breakdown(counts, family, part["day"], "threat_type"),
            "ioc_types": breakdown(counts, family, part["day"], "ioc_type"),
        })
    episodes = pd.DataFrame(rows, columns=EPISODE_COLUMNS)
    return episodes.sort_values(["iocs", "peak_score"], ascending=False).reset_index(drop=True)


def count_episodes(spikes: pd.DataFrame) -> int:
    return 0 if spikes.empty else int(episode_numbers(spikes.sort_values(["family", "day"])).max())


def detect(counts: pd.DataFrame, first: date | None, last: date | None, settings: Settings = Settings()) -> Detection:
    """Spikes, episodes and evaluation metrics on the full days of the history."""
    daily = daily_series(counts, first, last)
    baseline, score = scores(daily, settings) if not daily.empty else (daily, daily)
    spikes = find_spikes(daily, baseline, score, settings)
    episodes = find_episodes(spikes, counts)

    weeks = len(daily) / 7 if len(daily) else 0
    sensitivity = {}
    for min_score in SENSITIVITY_SCORES:
        for min_iocs in SENSITIVITY_IOCS:
            other = Settings(**{**settings.as_dict(), "min_score": min_score, "min_iocs": min_iocs})
            found = find_spikes(daily, baseline, score, other)
            key = f"score_{min_score}_iocs_{min_iocs}"
            sensitivity[key] = {"spikes": len(found), "episodes": count_episodes(found)}
    scored = int(baseline.notna().any(axis=1).sum()) if not daily.empty else 0
    metrics = {
        "settings": settings.as_dict(),
        "history": {
            "first_full_day": str(daily.index.min().date()) if len(daily) else None,
            "last_full_day": str(daily.index.max().date()) if len(daily) else None,
            "full_days": len(daily),
            "scored_days": scored,
            "families": int(daily.shape[1]),
        },
        "spikes": len(spikes),
        "families_with_spikes": int(spikes["family"].nunique()) if not spikes.empty else 0,
        "episodes": len(episodes),
        "episodes_per_week": round(len(episodes) / weeks, 1) if weeks else 0.0,
        "sensitivity": sensitivity,
    }
    return Detection(daily=daily, spikes=spikes, episodes=episodes, metrics=metrics)
