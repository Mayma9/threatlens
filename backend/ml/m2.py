"""Model M2 (FR-24, US13): probability that a CVE is exploited soon after its publication, an honest benchmark
compared with EPSS. EPSS stays an input of the priority score (FR-10): M2 does not replace it.

Plain pandas / scikit-learn code without Django, used by the commands train_m2 and score_m2 and by the pipeline
(scoring step), with the Django database connection. The notebook ml/notebooks/m2_exploitation.ipynb explains
the choices with the same method (decisions of 25 Nov 2026 in docs/decisions.md).

Label: 1 when the CVE was added to the CISA KEV catalog within HORIZON_DAYS of its publication (an addition
before the publication counts). Only the CVEs whose 180 days are over at the KEV snapshot (the latest
date_added loaded) are labelled: a more recent CVE has not had the time to enter the catalog.

Features: only what the CNA published with the CVE, so that they exist on the day of publication (risk R11):
  CNA CVSS score and vector (newest version: 3.1, 3.0, 4.0, then 2.0), the CNA itself (assigner), the CWEs
  named by the CNA, the affected vendors and the number of products, and the title and description (TF-IDF
  reduced by TruncatedSVD) where the exploitation phrases ("exploited in the wild", "KEV"...) are masked.
Excluded (leakage, LEAKING_COLUMNS): NVD and CISA ADP scores and CWEs (added later; the CISA ADP SSVC
Exploitation field is almost the label), EPSS, the KEV fields, ThreatFox, alerts, nvd_status, the effective
severity and the M1 prediction. The data frame keeps epss_score only to store it with the prediction.

Time split with a gap (risk R11): train 2022-01 -> 2024-06, validation 2024-07 -> 2024-12, gap 2025-01 -> 2025-06
(not used: on 1 Jul 2025 its labels were not known yet), test from 2025-07-01.
Method: HistGradientBoostingClassifier on the features, rare positives weighted, settings chosen on the
validation period, then refit on train + validation and measured once on the test period, against the EPSS
score of the Sunday after publication (dated EPSS files) for the same CVEs, the CNA CVSS score alone and a
random ranking. The deployed model has the same settings, refit on every labelled CVE.
Confidence of a prediction: percentile of its probability among the test-period CVEs (share of them that the
deployed model scores lower): max(p, 1 - p) would be about 1 for almost every CVE.
"""

from __future__ import annotations

import gzip
import re
import time
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Callable

import numpy as np
import pandas as pd
import requests
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import average_precision_score, roc_auc_score

HORIZON_DAYS = 180
TRAIN_FROM = "2022-01-01"  # the KEV catalog started in Nov 2021 with a bulk addition of old CVEs
VALID_FROM = "2024-07-01"
GAP_FROM = "2025-01-01"
TEST_FROM = "2025-07-01"
RANDOM_STATE = 42
PRECISION_AT = (50, 100, 500)
SETTINGS = [  # compared on the validation period (PR-AUC), as in the notebook
    {"learning_rate": 0.05, "max_iter": 200, "max_leaf_nodes": 15, "l2_regularization": 1.0},
    {"learning_rate": 0.05, "max_iter": 400, "max_leaf_nodes": 31, "l2_regularization": 1.0},
    {"learning_rate": 0.1, "max_iter": 200, "max_leaf_nodes": 15, "min_samples_leaf": 50, "l2_regularization": 1.0},
]
CATEGORICAL = ["assigner", "cna_version", "cvss_AV", "cvss_AC", "cvss_PR", "cvss_UI", "cvss_C", "cvss_I", "cvss_A"]
NUMERIC = ["cna_score", "n_products", "n_vendors", "n_cwes", "text_length"]
FEATURES = CATEGORICAL + NUMERIC + ["vendors", "cwes", "text"]
# Known after the publication or derived from the exploitation: never a feature (tests check it)
LEAKING_COLUMNS = ["epss_score", "epss_percentile", "kev_added", "label", "nvd_status", "effective_severity",
                   "effective_score", "is_severity_predicted", "nvd_score", "adp_score", "ssvc_exploitation"]
CVSS_VERSION_ORDER = {"3.1": 0, "3.0": 1, "4.0": 2, "2.0": 3}
CVSS_KEYS = {"AV": ["AV"], "AC": ["AC"], "PR": ["PR", "Au"], "UI": ["UI"],
             "C": ["C", "VC"], "I": ["I", "VI"], "A": ["A", "VA"]}  # CVSS 3.x / 4.0 names, then 2.0
EXPLOITATION_PHRASES = re.compile(
    r"exploited in the wild|actively exploited|active exploitation|being exploited|been exploited"
    r"|known to be exploited|known exploited|under active attack|targeted attacks?|in the wild"
    r"|\bkev\b|\bcisa\b", re.IGNORECASE)
EPSS_DATED_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
HTTP_TIMEOUT = 60

# One row per CVE. {where} is a condition on the CVE (alias v). Only the CNA data are read for the features.
CVES_SQL = """
SELECT v.id, v.cve_id, (v.published_at AT TIME ZONE 'UTC')::date AS published, v.assigner, v.title,
       v.description, v.epss_score, k.date_added AS kev_added,
       cna.base_score AS cna_score, cna.version AS cna_version, cna.vector AS cna_vector,
       COALESCE((SELECT array_agg(DISTINCT p.vendor ORDER BY p.vendor)
                 FROM cti_affectedproduct a JOIN cti_product p ON p.id = a.product_id
                 WHERE a.vulnerability_id = v.id), '{{}}') AS vendors,
       (SELECT count(*) FROM cti_affectedproduct a WHERE a.vulnerability_id = v.id) AS n_products,
       COALESCE((SELECT array_agg(DISTINCT w.cwe_id ORDER BY w.cwe_id)
                 FROM cti_vulnerabilityweakness vw JOIN cti_weakness w ON w.id = vw.weakness_id
                 WHERE vw.vulnerability_id = v.id AND vw.provider = 'CNA'), '{{}}') AS cwes
FROM cti_vulnerability v
LEFT JOIN cti_keventry k ON k.vulnerability_id = v.id
LEFT JOIN LATERAL (
    SELECT m.base_score, m.version, m.vector
    FROM cti_cvssmetric m
    WHERE m.vulnerability_id = v.id AND m.provider = 'CNA'
    ORDER BY CASE m.version WHEN '3.1' THEN 0 WHEN '3.0' THEN 1 WHEN '4.0' THEN 2 WHEN '2.0' THEN 3 ELSE 9 END
    LIMIT 1
) AS cna ON true
WHERE v.published_at IS NOT NULL AND {where}
ORDER BY v.id
"""


# ---- data -------------------------------------------------------------------------
def query(connection, sql: str, params=None) -> pd.DataFrame:
    """Runs a SELECT on a DB-API connection (Django's or psycopg's) and returns a DataFrame."""
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        columns = [column[0] for column in cursor.description]
        return pd.DataFrame(cursor.fetchall(), columns=columns)


def vector_parts(vector) -> dict:
    """'CVSS:3.1/AV:N/AC:L/...' -> {'AV': 'N', 'AC': 'L', ...}; 'AV:N/AC:L/Au:N/...' (CVSS 2.0) works too."""
    parts = {}
    for item in str(vector or "").split("/"):
        if ":" in item and not item.startswith("CVSS"):
            key, value = item.split(":", 1)
            parts[key] = value
    return parts


def blank_as_missing(values: pd.Series) -> pd.Series:
    """An empty CNA name or CVSS version is a missing value, not a category."""
    return values.where(values.fillna("").astype(str) != "", None)


def prepare(raw: pd.DataFrame) -> pd.DataFrame:
    """Rows of CVES_SQL -> one row per CVE (index: vulnerability id) with the columns used as features."""
    data = raw.set_index("id")
    data["published"] = pd.to_datetime(data["published"])
    data["kev_added"] = pd.to_datetime(data["kev_added"])
    data["assigner"] = blank_as_missing(data["assigner"])
    text = (data["title"].fillna("") + " " + data["description"].fillna("")).str.strip()
    data["has_exploitation_phrase"] = text.str.contains(EXPLOITATION_PHRASES)
    data["text"] = text.str.replace(EXPLOITATION_PHRASES, " ", regex=True)
    data["cna_score"] = pd.to_numeric(data["cna_score"], errors="coerce").astype(float)
    data["cna_version"] = blank_as_missing(data["cna_version"])
    parts = data["cna_vector"].map(vector_parts)
    for name, keys in CVSS_KEYS.items():
        data["cvss_" + name] = parts.map(lambda p, keys=keys: next((p[k] for k in keys if k in p), None))
    data["vendors"] = data["vendors"].map(lambda values: list(values or []))
    data["cwes"] = data["cwes"].map(lambda values: list(values or []))
    data["n_products"] = data["n_products"].astype(float)
    data["n_vendors"] = data["vendors"].map(len).astype(float)
    data["n_cwes"] = data["cwes"].map(len).astype(float)
    data["text_length"] = data["text"].str.len().astype(float)
    data["epss_score"] = pd.to_numeric(data["epss_score"], errors="coerce").astype(float)
    return data


def load(connection, where: str, params=None) -> pd.DataFrame:
    return prepare(query(connection, CVES_SQL.format(where=where), params))


def load_features(connection, ids: list[int]) -> pd.DataFrame:
    """The CVEs to score, with the same columns as the training data."""
    return load(connection, "v.id = ANY(%(ids)s)", {"ids": list(ids)})


def kev_snapshot(connection) -> date | None:
    """Latest KEV addition loaded: the labels are known up to this day."""
    return query(connection, "SELECT max(date_added) AS day FROM cti_keventry")["day"].iloc[0]


def load_labelled(connection, since: str = TRAIN_FROM, horizon_days: int = HORIZON_DAYS) -> tuple[pd.DataFrame, date]:
    """CVEs published from `since` whose horizon is over at the KEV snapshot, with their label."""
    snapshot = kev_snapshot(connection)
    if snapshot is None:
        raise ValueError("No KEV entry in the database: the label of M2 needs the CISA KEV catalog (source kev)")
    last_published = snapshot - timedelta(days=horizon_days)
    data = load(connection, "v.published_at >= %(since)s AND (v.published_at AT TIME ZONE 'UTC')::date <= %(last)s",
                {"since": since, "last": last_published})
    return add_label(data, horizon_days), snapshot


def add_label(data: pd.DataFrame, horizon_days: int = HORIZON_DAYS) -> pd.DataFrame:
    data["label"] = (data["kev_added"].notna()
                     & (data["kev_added"] <= data["published"] + pd.Timedelta(days=horizon_days))).astype(int)
    return data


# ---- features and model -------------------------------------------------------------
class Features:
    """Learns the vocabularies on a training part only, then turns any part into a matrix."""

    def __init__(self, train: pd.DataFrame, top_vendors=100, top_cwes=50, top_categories=50, svd_dims=100, min_df=5):
        self.categories = {c: train[c].dropna().value_counts().index[:top_categories].tolist() for c in CATEGORICAL}
        self.vendors = pd.Series([v for values in train["vendors"] for v in values], dtype=object
                                 ).value_counts().index[:top_vendors].tolist()
        self.cwes = pd.Series([c for values in train["cwes"] for c in values], dtype=object
                              ).value_counts().index[:top_cwes].tolist()
        self.tfidf = TfidfVectorizer(min_df=min_df, max_features=50000, ngram_range=(1, 2), sublinear_tf=True,
                                     stop_words="english")
        text = self.tfidf.fit_transform(train["text"])
        self.svd = TruncatedSVD(n_components=max(1, min(svd_dims, text.shape[1] - 1)), random_state=RANDOM_STATE)
        self.svd.fit(text)

    @staticmethod
    def flags(lists: pd.Series, names: list[str], prefix: str) -> dict:
        index = {name: i for i, name in enumerate(names)}
        matrix = np.zeros((len(lists), len(names)))
        for row, items in enumerate(lists):
            for item in items:
                column = index.get(item)
                if column is not None:
                    matrix[row, column] = 1.0
        return {f"{prefix}_{i}": matrix[:, i] for i in range(len(names))}

    def transform(self, part: pd.DataFrame) -> pd.DataFrame:
        columns = {}
        for c in CATEGORICAL:
            codes = {value: i for i, value in enumerate(self.categories[c])}
            columns[c] = part[c].map(codes).astype(float).to_numpy()
        for c in NUMERIC:
            columns[c] = part[c].astype(float).to_numpy()
        columns.update(self.flags(part["vendors"], self.vendors, "vendor"))
        columns.update(self.flags(part["cwes"], self.cwes, "cwe"))
        text = self.svd.transform(self.tfidf.transform(part["text"]))
        for i in range(text.shape[1]):
            columns[f"text_{i}"] = text[:, i]
        return pd.DataFrame(columns, index=part.index)

    @property
    def categorical_mask(self) -> list[bool]:
        text_dims = self.svd.components_.shape[0]  # fewer than n_components when there are few documents
        return [True] * len(CATEGORICAL) + [False] * (len(NUMERIC) + len(self.vendors) + len(self.cwes) + text_dims)


def sample_weights(labels) -> np.ndarray:
    """The rare positives weigh as much as all the negatives together."""
    labels = np.asarray(labels)
    positive_weight = (labels == 0).sum() / max((labels == 1).sum(), 1)
    return np.where(labels == 1, positive_weight, 1.0)


def fit_classifier(features: Features, part: pd.DataFrame, settings: dict) -> HistGradientBoostingClassifier:
    classifier = HistGradientBoostingClassifier(categorical_features=features.categorical_mask, early_stopping=False,
                                                random_state=RANDOM_STATE, **settings)
    return classifier.fit(features.transform(part), part["label"], sample_weight=sample_weights(part["label"]))


@dataclass
class ExploitationModel:
    """The deployed M2: features learnt on every labelled CVE, the classifier, and the reference probabilities
    (test-period CVEs, sorted) that turn a probability into a percentile, stored as the confidence."""

    features: Features
    classifier: HistGradientBoostingClassifier
    reference: np.ndarray = field(default_factory=lambda: np.array([]))
    horizon_days: int = HORIZON_DAYS

    def probabilities(self, data: pd.DataFrame) -> np.ndarray:
        if data.empty:
            return np.array([])
        return self.classifier.predict_proba(self.features.transform(data))[:, 1]

    def confidences(self, probabilities) -> np.ndarray:
        """Share of the test-period CVEs that the model scores lower, 0-1."""
        probabilities = np.asarray(probabilities, dtype=float)
        if len(self.reference) == 0:
            return np.full(len(probabilities), 0.5)
        return np.searchsorted(self.reference, probabilities, side="left") / len(self.reference)

    def predict(self, data: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        probabilities = self.probabilities(data)
        return probabilities, self.confidences(probabilities)


# ---- EPSS of the same date --------------------------------------------------------------
def sunday_after(published: pd.Series) -> pd.Series:
    """The Sunday strictly after each publication day (a CVE published on a Sunday gets the next one)."""
    weekday = published.dt.weekday  # Monday 0 ... Sunday 6
    return published + pd.to_timedelta(((6 - weekday - 1) % 7) + 1, unit="D")


def epss_files(folder: Path, download: bool = True) -> Callable[[date], pd.Series | None]:
    """EPSS scores of one day (CVE id -> score) from the dated file epss_scores-YYYY-MM-DD.csv.gz in `folder`,
    downloaded once from the EPSS site. None when the file is missing and cannot be downloaded."""
    folder = Path(folder)

    def scores_of(day: date) -> pd.Series | None:
        path = folder / f"epss_scores-{day:%Y-%m-%d}.csv.gz"
        if not path.exists():
            if not download:
                return None
            folder.mkdir(parents=True, exist_ok=True)
            partial = path.with_suffix(".part")
            try:
                with requests.get(EPSS_DATED_URL.format(day=f"{day:%Y-%m-%d}"), stream=True, timeout=HTTP_TIMEOUT) as response:
                    response.raise_for_status()
                    with open(partial, "wb") as out:
                        for chunk in response.iter_content(chunk_size=1 << 20):
                            out.write(chunk)
                partial.replace(path)
            except (requests.RequestException, OSError):
                partial.unlink(missing_ok=True)
                return None
        try:
            scores = pd.read_csv(path, comment="#", usecols=["cve", "epss"])
        except (OSError, ValueError, EOFError, gzip.BadGzipFile):
            return None  # damaged file: delete it to download it again
        return scores.drop_duplicates("cve").set_index("cve")["epss"].astype(float)

    return scores_of


def epss_at_publication(part: pd.DataFrame, scores_of: Callable[[date], pd.Series | None]) -> tuple[pd.Series, list[str]]:
    """EPSS score of each CVE on the Sunday after its publication; the days whose file is missing."""
    days = sunday_after(part["published"])
    values = pd.Series(np.nan, index=part.index, dtype=float)
    missing = []
    for day, ids in days.groupby(days).groups.items():
        scores = scores_of(pd.Timestamp(day).date())
        if scores is None:
            missing.append(f"{pd.Timestamp(day):%Y-%m-%d}")
            continue
        values.loc[ids] = part.loc[ids, "cve_id"].map(scores).astype(float).to_numpy()
    return values, missing


# ---- evaluation -------------------------------------------------------------------
def precision_at(labels, scores, k: int) -> float:
    """Share of exploited CVEs among the k highest scores (ties broken at random, fixed seed)."""
    labels, scores = np.asarray(labels), np.asarray(scores, dtype=float)
    if len(labels) == 0:
        return 0.0
    tie_breaker = np.random.RandomState(RANDOM_STATE).random_sample(len(scores))
    order = np.lexsort((tie_breaker, -scores))
    return float(labels[order[:k]].mean())


def evaluate(labels, scores) -> dict:
    """PR-AUC (main metric: about 0.4 % positives), ROC-AUC and precision@k."""
    labels, scores = np.asarray(labels).astype(int), np.asarray(scores, dtype=float)
    both_classes = 0 < labels.sum() < len(labels)
    row = {
        "cves": int(len(labels)),
        "positives": int(labels.sum()),
        "pr_auc": round(float(average_precision_score(labels, scores)), 4) if both_classes else None,
        "roc_auc": round(float(roc_auc_score(labels, scores)), 4) if both_classes else None,
    }
    for k in PRECISION_AT:
        row[f"precision_at_{k}"] = round(precision_at(labels, scores, k), 4)
    return row


def compare_with_epss(test: pd.DataFrame, m2_scores: np.ndarray, epss: pd.Series, missing_days: list[str]) -> dict:
    """M2, EPSS of the Sunday after publication, the CNA CVSS score alone and a random ranking, on the same
    test CVEs: the ones that have an EPSS score on that day."""
    has_epss = epss.notna().to_numpy()
    labels = test["label"].to_numpy()[has_epss]
    result = {"cves": int(has_epss.sum()), "positives": int(labels.sum()),
              "cves_without_epss": int((~has_epss).sum()), "epss_files_missing": len(missing_days),
              "epss_days_missing": missing_days}
    if has_epss.sum() == 0:
        return result
    random_scores = np.random.RandomState(RANDOM_STATE).random_sample(int(has_epss.sum()))
    result.update({
        "m2": evaluate(labels, m2_scores[has_epss]),
        "epss": evaluate(labels, epss.to_numpy()[has_epss]),
        "cna_cvss": evaluate(labels, test["cna_score"].fillna(0).to_numpy()[has_epss]),
        "random": evaluate(labels, random_scores),
    })
    return result


# ---- training ---------------------------------------------------------------------
def split(data: pd.DataFrame, valid_from: str, gap_from: str, test_from: str):
    published = data["published"]
    fit = data[published < pd.Timestamp(valid_from)]
    valid = data[(published >= pd.Timestamp(valid_from)) & (published < pd.Timestamp(gap_from))]
    gap = data[(published >= pd.Timestamp(gap_from)) & (published < pd.Timestamp(test_from))]
    test = data[published >= pd.Timestamp(test_from)]
    return fit, valid, gap, test


def train(data: pd.DataFrame, *, snapshot: date | None = None, valid_from: str = VALID_FROM, gap_from: str = GAP_FROM,
          test_from: str = TEST_FROM, settings_list=SETTINGS, epss_source: Callable[[date], pd.Series | None] | None = None,
          horizon_days: int = HORIZON_DAYS, log=print, **feature_options) -> tuple[ExploitationModel, dict]:
    """Chooses the settings on the validation period, measures the test period against EPSS, then refits on every
    labelled CVE. Returns the model to deploy and its metrics."""
    started = time.monotonic()

    def step(message: str) -> None:
        log(f"[{(time.monotonic() - started) / 60:4.1f} min] {message}")

    fit, valid, gap, test = split(data, valid_from, gap_from, test_from)
    for name, part in (("train", fit), ("validation", valid), ("test", test)):
        if part.empty or part["label"].sum() == 0:
            raise ValueError(f"The {name} period has {len(part)} CVEs and {int(part['label'].sum())} exploited: "
                             "M2 needs exploited CVEs in train, validation and test (load the kev source)")
    step(f"labelled CVEs: train {len(fit):,} ({fit.label.sum()} exploited), validation {len(valid):,} "
         f"({valid.label.sum()}), gap {len(gap):,} (not used), test {len(test):,} ({test.label.sum()})")

    # 1. Settings chosen on the validation period
    features = Features(fit, **feature_options)
    validation = {}
    for number, settings in enumerate(settings_list):
        classifier = fit_classifier(features, fit, settings)
        scores = classifier.predict_proba(features.transform(valid))[:, 1]
        validation[number] = round(float(average_precision_score(valid["label"], scores)), 4)
    best = max(validation, key=validation.get)
    step(f"validation PR-AUC by settings: {validation} -> settings {best}")

    # 2. Test period: a model refit on train + validation (labels all known before the test period)
    known = pd.concat([fit, valid])
    test_features = Features(known, **feature_options)
    test_classifier = fit_classifier(test_features, known, settings_list[best])
    m2_scores = test_classifier.predict_proba(test_features.transform(test))[:, 1]
    headline = evaluate(test["label"], m2_scores)
    step(f"test: PR-AUC {headline['pr_auc']} on {len(test):,} CVEs, precision@50 {headline['precision_at_50']}")
    if epss_source is None:
        epss, missing_days = pd.Series(np.nan, index=test.index), ["no EPSS source"]
    else:
        epss, missing_days = epss_at_publication(test, epss_source)
    compared = compare_with_epss(test, m2_scores, epss, missing_days)
    if "epss" in compared:
        step(f"same {compared['cves']:,} CVEs: PR-AUC M2 {compared['m2']['pr_auc']}, EPSS {compared['epss']['pr_auc']}"
             f"; precision@50 M2 {compared['m2']['precision_at_50']}, EPSS {compared['epss']['precision_at_50']}")
    else:
        step(f"no EPSS file could be read ({len(missing_days)} days missing): no comparison with EPSS")

    # 3. Model put in production: same settings, refit on every labelled CVE
    deployed_features = Features(data, **feature_options)
    deployed_classifier = fit_classifier(deployed_features, data, settings_list[best])
    deployed = ExploitationModel(deployed_features, deployed_classifier, horizon_days=horizon_days)
    deployed.reference = np.sort(deployed.probabilities(test))
    step(f"final model fitted on {len(data):,} CVEs ({int(data.label.sum())} exploited)")

    phrases = data.groupby("label")["has_exploitation_phrase"].mean()
    m2_pr_auc = compared.get("m2", {}).get("pr_auc")
    epss_pr_auc = compared.get("epss", {}).get("pr_auc")
    first_day, last_day = data.published.min().date().isoformat(), data.published.max().date().isoformat()
    metrics = {
        **{key: value for key, value in headline.items() if key not in ("cves", "positives")},  # all test CVEs
        "base_rate": round(float(test["label"].mean()), 4),
        "compared_with_epss": compared,
        "epss_better": None if m2_pr_auc is None or epss_pr_auc is None else epss_pr_auc > m2_pr_auc,
        "label": f"added to the CISA KEV catalog within {horizon_days} days of publication",
        "horizon_days": horizon_days,
        "kev_snapshot": snapshot.isoformat() if snapshot else None,
        "settings": settings_list[best],
        "validation_pr_auc_by_settings": {str(number): score for number, score in validation.items()},
        "features": ["CNA CVSS score and vector", "CNA (assigner)", "CWEs named by the CNA",
                     "affected vendors and number of products", "title and description (TF-IDF + SVD), "
                     "exploitation phrases masked"],
        "exploitation_phrases_before_masking": {
            "exploited": round(float(phrases.get(1, 0.0)), 4), "not_exploited": round(float(phrases.get(0, 0.0)), 4)},
        "confidence": "percentile of the probability among the test-period CVEs",
        "periods": {
            "train": f"{first_day} to {valid_from}",
            "validation": f"{valid_from} to {gap_from}",
            "gap_not_used": f"{gap_from} to {test_from}",
            "test": f"{test_from} to {last_day}",
            "deployed_fit": f"{first_day} to {last_day}",
        },
        "sizes": {"train": len(fit), "validation": len(valid), "gap": len(gap), "test": len(test),
                  "deployed_fit": len(data)},
        "positives": {"train": int(fit.label.sum()), "validation": int(valid.label.sum()),
                      "gap": int(gap.label.sum()), "test": int(test.label.sum())},
        "trained_on": date.today().isoformat(),
    }
    return deployed, metrics
