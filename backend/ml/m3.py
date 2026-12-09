"""Model M3 (FR-25, US17): clusters of ATT&CK threat groups that use similar techniques.

Plain pandas / scipy / scikit-learn code without Django, shared by the command cluster_m3 (Django database
connection) and the notebook ml/notebooks/m3_clustering.ipynb (psycopg connection).

Data: the "uses" links between the ATT&CK groups and the techniques (attack connector), as a binary
group x technique matrix (FR-25).
  - A sub-technique counts as its parent technique (T1059.001 -> T1059): reports describe the same
    behavior at different levels of detail.
  - Groups with fewer than MIN_TECHNIQUES techniques are not clustered: too little is known about them.

Method (FR-25): Jaccard distance between the technique sets of two groups, hierarchical clustering with
complete linkage (average linkage puts almost every group in the same cluster, see the notebook). The number
of clusters is the cut with the best silhouette score among the cuts whose largest cluster keeps at most
MAX_CLUSTER_SHARE of the groups: a cluster must stay small enough to be reviewed by an analyst.

Evaluation: silhouette score, compared with the same clustering on random matrices that keep the number of
techniques of each group and how common each technique is (a score above them means that the clusters are
not chance); qualitative review of the clusters with the supervisor, from their signature techniques
(techniques used by at least half of the members, the most distinctive first).
Cluster 1 is the largest cluster.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from scipy.cluster.hierarchy import fcluster, linkage
from scipy.spatial.distance import pdist, squareform
from sklearn.metrics import silhouette_score

MIN_TECHNIQUES = 5  # groups with fewer techniques (after the roll-up) are not clustered
LINKAGE = "complete"
K_MIN, K_MAX = 5, 40  # numbers of clusters tried
MAX_CLUSTER_SHARE = 0.25  # largest cluster allowed, as a share of the clustered groups
SIGNATURE_SHARE = 0.5  # a technique used by at least half of the members describes the cluster
SIGNATURE_SIZE = 8
RANDOM_REPEATS = 5

LINKS_SQL = """
SELECT g.group_id, t.technique_id
FROM cti_threatgroup g
JOIN cti_threatgroup_techniques gt ON gt.threatgroup_id = g.id
JOIN cti_technique t ON t.id = gt.technique_id
ORDER BY g.group_id, t.technique_id
"""


def query(connection, sql: str, params=None) -> pd.DataFrame:
    """Runs a query on a DB-API connection (Django or psycopg) and returns a DataFrame."""
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        columns = [column[0] for column in cursor.description]
        return pd.DataFrame(cursor.fetchall(), columns=columns)


def parent(technique_id: str) -> str:
    """T1059.001 -> T1059; a technique stays itself."""
    return technique_id.split(".")[0]


def build_matrix(links: pd.DataFrame) -> pd.DataFrame:
    """Binary matrix: one row per group (ATT&CK id), one column per parent technique, True when the group uses it."""
    if links.empty:
        return pd.DataFrame(dtype=bool)
    rolled = links.assign(technique_id=links["technique_id"].map(parent)).drop_duplicates(["group_id", "technique_id"])
    matrix = pd.crosstab(rolled["group_id"], rolled["technique_id"]).astype(bool)
    matrix.columns.name = None
    matrix.index.name = "group_id"
    return matrix


def load_matrix(connection) -> pd.DataFrame:
    return build_matrix(query(connection, LINKS_SQL))


def similarity(techniques_a: set[str], techniques_b: set[str]) -> float:
    """Jaccard similarity of two technique sets (1 - Jaccard distance): shared techniques / techniques of either."""
    union = techniques_a | techniques_b
    return len(techniques_a & techniques_b) / len(union) if union else 0.0


def distances(matrix: pd.DataFrame) -> np.ndarray:
    """Condensed Jaccard distance matrix between the rows (scipy format)."""
    return pdist(matrix.to_numpy(dtype=bool), metric="jaccard")


def cut(tree: np.ndarray, k: int, index: pd.Index) -> pd.Series:
    """Cuts the tree into at most k clusters, numbered by size: cluster 1 is the largest."""
    raw = pd.Series(fcluster(tree, k, criterion="maxclust"), index=index)
    order = raw.value_counts().sort_index().sort_values(ascending=False, kind="stable").index
    return raw.map({old: new for new, old in enumerate(order, start=1)}).rename("cluster")


def evaluate_cuts(matrix: pd.DataFrame, k_min: int = K_MIN, k_max: int = K_MAX,
                  max_share: float = MAX_CLUSTER_SHARE, method: str = LINKAGE) -> pd.DataFrame:
    """Silhouette score, largest cluster and single-group clusters for each number of clusters tried."""
    condensed = distances(matrix)
    square = squareform(condensed)
    tree = linkage(condensed, method=method)
    rows = []
    for k in range(k_min, min(k_max, len(matrix) - 1) + 1):
        labels = cut(tree, k, matrix.index)
        if labels.nunique() < 2:
            continue
        sizes = labels.value_counts()
        rows.append({
            "k": k,
            "silhouette": round(float(silhouette_score(square, labels, metric="precomputed")), 4),
            "largest": int(sizes.max()),
            "single_group_clusters": int((sizes == 1).sum()),
            "allowed": bool(sizes.max() <= max_share * len(matrix)),
        })
    return pd.DataFrame(rows, columns=["k", "silhouette", "largest", "single_group_clusters", "allowed"])


def choose_k(cuts: pd.DataFrame) -> int:
    """Best silhouette among the allowed cuts (every cut when none is allowed)."""
    candidates = cuts[cuts["allowed"]] if cuts["allowed"].any() else cuts
    return int(candidates.sort_values(["silhouette", "k"], ascending=[False, True]).iloc[0]["k"])


def random_matrix(matrix: pd.DataFrame, rng: np.random.Generator) -> pd.DataFrame:
    """Same number of techniques per group, techniques drawn as often as in the real matrix."""
    frequency = matrix.mean().to_numpy(dtype=float)
    weights = frequency / frequency.sum()
    values = np.zeros(matrix.shape, dtype=bool)
    for row, count in enumerate(matrix.sum(axis=1).to_numpy()):
        values[row, rng.choice(matrix.shape[1], size=int(count), replace=False, p=weights)] = True
    return pd.DataFrame(values, index=matrix.index, columns=matrix.columns)


def silhouette_at(matrix: pd.DataFrame, k: int, method: str = LINKAGE) -> float:
    condensed = distances(matrix)
    labels = cut(linkage(condensed, method=method), k, matrix.index)
    if labels.nunique() < 2:
        return 0.0
    return float(silhouette_score(squareform(condensed), labels, metric="precomputed"))


def random_silhouette(matrix: pd.DataFrame, k: int, repeats: int = RANDOM_REPEATS, seed: int = 0) -> float:
    """Mean silhouette of the same clustering (same k) on random matrices."""
    rng = np.random.default_rng(seed)
    return float(np.mean([silhouette_at(random_matrix(matrix, rng), k) for _ in range(repeats)]))


def signatures(matrix: pd.DataFrame, labels: pd.Series, share: float = SIGNATURE_SHARE,
               size: int = SIGNATURE_SIZE) -> dict[int, list[str]]:
    """Techniques used by at least `share` of the members of each cluster, the most distinctive first.

    Distinctive: used much more often in the cluster than by all the clustered groups. A technique that
    almost every group uses (e.g. T1059 Command and Scripting Interpreter) comes last.
    """
    overall = matrix.mean()
    result = {}
    for cluster, members in labels.groupby(labels):
        usage = matrix.loc[members.index].mean()
        usage = usage[usage >= share]
        ordered = sorted(usage.items(), key=lambda item: (-(item[1] - overall[item[0]]), item[0]))
        result[int(cluster)] = [technique for technique, _ in ordered[:size]]
    return result


@dataclass
class Clustering:
    labels: dict[str, int]  # group id -> cluster (1 = largest)
    too_few_techniques: list[str]  # group ids not clustered
    cuts: pd.DataFrame
    metrics: dict = field(default_factory=dict)


def fit(matrix: pd.DataFrame, k: int | None = None, k_min: int = K_MIN, k_max: int = K_MAX,
        min_techniques: int = MIN_TECHNIQUES, seed: int = 0) -> Clustering:
    """Clusters the groups that have at least `min_techniques` techniques; k is chosen by silhouette when not given."""
    counts = matrix.sum(axis=1)
    kept = matrix[counts >= min_techniques]
    kept = kept.loc[:, kept.any()]
    if len(kept) < 3:
        raise ValueError(f"{len(kept)} groups with at least {min_techniques} techniques: at least 3 are needed")
    cuts = evaluate_cuts(kept, k_min=min(k_min, len(kept) - 1), k_max=k_max)
    k = k or choose_k(cuts)
    labels = cut(linkage(distances(kept), method=LINKAGE), k, kept.index)
    silhouette = silhouette_at(kept, k)
    sizes = labels.value_counts().sort_index()
    signature = signatures(kept, labels)
    metrics = {
        "silhouette": round(silhouette, 3),
        "random_silhouette": round(random_silhouette(kept, k, seed=seed), 3),
        "n_clusters": int(labels.nunique()),
        "groups_clustered": len(kept),
        "groups_too_few_techniques": int((counts < min_techniques).sum()),
        "techniques": int(kept.shape[1]),
        "largest_cluster": int(sizes.max()),
        "single_group_clusters": int((sizes == 1).sum()),
        "clusters": [{"cluster": int(cluster), "size": int(size), "signature": signature[int(cluster)]}
                     for cluster, size in sizes.items()],
        "silhouette_by_k": {str(row.k): row.silhouette for row in cuts.itertuples()},
        "settings": {
            "matrix": "binary group x technique, sub-techniques counted as their parent technique",
            "min_techniques": min_techniques,
            "distance": "Jaccard",
            "linkage": LINKAGE,
            "k_range": [k_min, k_max],
            "max_cluster_share": MAX_CLUSTER_SHARE,
            "signature_share": SIGNATURE_SHARE,
        },
    }
    return Clustering(
        labels={group: int(cluster) for group, cluster in labels.items()},
        too_few_techniques=sorted(counts[counts < min_techniques].index),
        cuts=cuts,
        metrics=metrics,
    )
