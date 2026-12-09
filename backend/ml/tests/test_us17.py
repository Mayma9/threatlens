"""Acceptance tests of US17: APT groups with similar techniques (FR-13, FR-25, model M3)."""

import io
import tempfile
from pathlib import Path

import joblib
import pandas as pd
from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role
from accounts.tests.test_us01 import make_user
from cti.models import Software, Technique, ThreatGroup
from ml import m3
from ml.clustering import apply_clusters
from ml.models import MLModel, MLTask

# Three families of groups that use different techniques, each group with a small variation
FAMILIES = {
    "A": [f"T10{n:02d}" for n in range(1, 8)],
    "B": [f"T11{n:02d}" for n in range(1, 8)],
    "C": [f"T12{n:02d}" for n in range(1, 8)],
}


def family_links() -> pd.DataFrame:
    rows = []
    for family, techniques in FAMILIES.items():
        for i in range(4):
            group = f"{family}{i}"
            for technique in techniques[:6] if i % 2 else techniques[1:]:
                rows.append({"group_id": group, "technique_id": technique})
    rows += [{"group_id": "SMALL", "technique_id": t} for t in ("T1001", "T1101", "T1201")]  # 3 techniques only
    return pd.DataFrame(rows)


class M3CodeTests(SimpleTestCase):
    def test_sub_techniques_count_as_their_parent_technique(self):
        links = pd.DataFrame([
            {"group_id": "G1", "technique_id": "T1059"},
            {"group_id": "G1", "technique_id": "T1059.001"},
            {"group_id": "G2", "technique_id": "T1566.002"},
        ])
        matrix = m3.build_matrix(links)
        self.assertEqual(list(matrix.columns), ["T1059", "T1566"])
        self.assertEqual(matrix.loc["G1"].sum(), 1)
        self.assertTrue(matrix.loc["G2", "T1566"])

    def test_jaccard_similarity(self):
        self.assertAlmostEqual(m3.similarity({"T1", "T2", "T3"}, {"T2", "T3", "T4"}), 0.5)
        self.assertEqual(m3.similarity(set(), set()), 0.0)

    def test_groups_using_similar_techniques_end_in_the_same_cluster(self):
        result = m3.fit(m3.build_matrix(family_links()), k=3)
        clusters = {family: {result.labels[f"{family}{i}"] for i in range(4)} for family in FAMILIES}
        self.assertTrue(all(len(found) == 1 for found in clusters.values()))  # one cluster per family
        self.assertEqual(len({next(iter(found)) for found in clusters.values()}), 3)  # three different clusters
        self.assertEqual(result.metrics["n_clusters"], 3)

    def test_groups_with_too_few_techniques_are_not_clustered(self):
        result = m3.fit(m3.build_matrix(family_links()), k=3)
        self.assertNotIn("SMALL", result.labels)
        self.assertEqual(result.too_few_techniques, ["SMALL"])
        self.assertEqual(result.metrics["groups_too_few_techniques"], 1)
        self.assertEqual(result.metrics["groups_clustered"], 12)

    def test_silhouette_is_compared_with_random_matrices(self):
        metrics = m3.fit(m3.build_matrix(family_links()), k=3).metrics
        self.assertGreater(metrics["silhouette"], 0.5)
        self.assertGreater(metrics["silhouette"], metrics["random_silhouette"])
        self.assertIn("5", metrics["silhouette_by_k"])  # every cut tried is kept
        self.assertEqual(metrics["settings"]["distance"], "Jaccard")

    def test_signature_lists_the_techniques_shared_by_the_members(self):
        result = m3.fit(m3.build_matrix(family_links()), k=3)
        for item in result.metrics["clusters"]:
            self.assertEqual(item["size"], 4)
            family = next(f for f, techniques in FAMILIES.items() if item["signature"][0] in techniques)
            self.assertTrue(set(item["signature"]) <= set(FAMILIES[family]))

    def test_number_of_clusters_keeps_the_largest_cluster_small_enough(self):
        cuts = pd.DataFrame([
            {"k": 5, "silhouette": 0.30, "largest": 40, "single_group_clusters": 0, "allowed": False},
            {"k": 6, "silhouette": 0.20, "largest": 20, "single_group_clusters": 0, "allowed": True},
            {"k": 7, "silhouette": 0.10, "largest": 15, "single_group_clusters": 1, "allowed": True},
        ])
        self.assertEqual(m3.choose_k(cuts), 6)

    def test_too_few_groups_is_refused(self):
        with self.assertRaises(ValueError):
            m3.fit(m3.build_matrix(family_links().query("group_id in ['A0', 'A1']")))


def load_families():
    """The family groups of FAMILIES in the database, with aliases and software."""
    techniques = {}
    for tid in sorted({t for ts in FAMILIES.values() for t in ts}):
        techniques[tid] = Technique.objects.create(technique_id=tid, stix_id=f"attack-pattern--{tid}", name=f"Technique {tid}")
    techniques["T1002.001"] = Technique.objects.create(technique_id="T1002.001", stix_id="attack-pattern--T1002.001",
                                                       name="Sub-technique of T1002", is_subtechnique=True)
    tool = Software.objects.create(software_id="S0001", stix_id="tool--1", name="Cobalt Strike", kind=Software.Kind.TOOL)
    groups = {}
    number = 1
    for _, row in family_links().groupby("group_id"):
        group_id = row.group_id.iloc[0]
        groups[group_id] = ThreatGroup.objects.create(
            group_id=f"G{number:04d}", stix_id=f"intrusion-set--{number}", name=f"Group {group_id}",
            aliases=[f"Alias {group_id}"],
        )
        groups[group_id].techniques.set(techniques[t] for t in row.technique_id)
        number += 1
    groups["A0"].techniques.add(techniques["T1002.001"])
    groups["A0"].software.add(tool)
    groups["EMPTY"] = ThreatGroup.objects.create(group_id="G0099", stix_id="intrusion-set--99", name="Group EMPTY")
    return groups


class ClusterCommandTests(TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.settings_override = override_settings(ML_MODELS_DIR=self.folder)
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)

    def test_cluster_m3_registers_a_version_and_writes_the_clusters(self):
        groups = load_families()
        out = io.StringIO()
        call_command("cluster_m3", "--activate", "--clusters", "3", stdout=out)
        model = MLModel.objects.get(name="m3-clustering", version="1")
        self.assertEqual((model.task, model.is_active, model.artifact), (MLTask.CLUSTERING, True, "m3_clustering_v1.joblib"))
        self.assertTrue((self.folder / model.artifact).exists())
        self.assertEqual(model.metrics["groups_without_techniques"], 1)
        for group in groups.values():
            group.refresh_from_db()
        self.assertEqual(len({groups[f"A{i}"].cluster_id for i in range(4)}), 1)
        self.assertNotEqual(groups["A0"].cluster_id, groups["B0"].cluster_id)
        self.assertIsNone(groups["SMALL"].cluster_id)
        self.assertIsNone(groups["EMPTY"].cluster_id)
        self.assertIn("3 clusters of 12 groups (2 not clustered", out.getvalue())
        self.assertIn("silhouette", out.getvalue())

    def test_a_new_version_is_not_active_by_default(self):
        load_families()
        call_command("cluster_m3", "--activate", "--clusters", "3", stdout=io.StringIO())
        before = dict(ThreatGroup.objects.values_list("group_id", "cluster_id"))
        call_command("cluster_m3", "--clusters", "2", stdout=io.StringIO())
        self.assertFalse(MLModel.objects.get(name="m3-clustering", version="2").is_active)
        self.assertEqual(dict(ThreatGroup.objects.values_list("group_id", "cluster_id")), before)

    def test_without_attack_data_the_command_explains_what_to_run(self):
        with self.assertRaisesMessage(CommandError, "--source attack"):
            call_command("cluster_m3", stdout=io.StringIO())

    def test_activating_a_version_in_the_admin_brings_its_clusters(self):
        groups = load_families()
        call_command("cluster_m3", "--activate", "--clusters", "3", stdout=io.StringIO())
        # v2: every family group in cluster 1 (made by hand)
        joblib.dump({"labels": {g.group_id: 1 for k, g in groups.items() if k not in ("SMALL", "EMPTY")}},
                    self.folder / "m3_clustering_v2.joblib")
        v2 = MLModel.objects.create(name="m3-clustering", task=MLTask.CLUSTERING, version="2", artifact="m3_clustering_v2.joblib",
                                    algorithm="test", metrics={"silhouette": 0.1, "clusters": []}, trained_at=timezone.now())
        admin = make_user("admin", Role.ADMIN, is_superuser=True)
        self.client.force_login(admin)
        response = self.client.post("/admin/ml/mlmodel/", {"action": "activate_version", "_selected_action": [v2.pk]},
                                    follow=True)
        self.assertContains(response, "The threat groups now show its clusters (12 groups clustered)")
        self.assertEqual(set(ThreatGroup.objects.exclude(cluster_id=None).values_list("cluster_id", flat=True)), {1})
        self.assertEqual(apply_clusters(MLModel.objects.get(version="1", name="m3-clustering")), 12)


class ThreatGroupPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.groups = load_families()
        cls.analyst = make_user("analyst", Role.ANALYST)

    def setUp(self):
        folder = Path(tempfile.mkdtemp())
        self.settings_override = override_settings(ML_MODELS_DIR=folder)
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        call_command("cluster_m3", "--activate", "--clusters", "3", stdout=io.StringIO())
        for group in self.groups.values():
            group.refresh_from_db()
        self.client.force_login(self.analyst)

    def test_list_shows_each_group_with_its_cluster(self):
        response = self.client.get(reverse("groups:list"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "14 groups")
        self.assertContains(response, f"Cluster {self.groups['A0'].cluster_id}")
        self.assertContains(response, "Not clustered")
        self.assertContains(response, "m3-clustering v1")
        self.assertContains(response, "silhouette")

    def test_list_filters_by_cluster_and_finds_a_group_by_alias(self):
        cluster = self.groups["B0"].cluster_id
        response = self.client.get(reverse("groups:list"), {"cluster": cluster})
        self.assertEqual({g.name for g in response.context["page"].object_list}, {f"Group B{i}" for i in range(4)})
        response = self.client.get(reverse("groups:list"), {"cluster": "none"})
        self.assertEqual({g.name for g in response.context["page"].object_list}, {"Group SMALL", "Group EMPTY"})
        response = self.client.get(reverse("groups:list"), {"q": "alias c2"})
        self.assertEqual([g.name for g in response.context["page"].object_list], ["Group C2"])

    def test_detail_shows_aliases_techniques_software_and_similar_groups(self):
        group = self.groups["A0"]
        response = self.client.get(reverse("groups:detail", args=[group.group_id]))
        self.assertEqual(response.status_code, 200)
        for text in ("Alias A0", "T1002.001", "Cobalt Strike", "Tool", "Signature techniques", "attack.mitre.org/groups/"):
            self.assertContains(response, text)
        similar = response.context["similar"]
        self.assertEqual({row["group"].name for row in similar}, {"Group A1", "Group A2", "Group A3"})
        self.assertEqual([row["similarity"] for row in similar], sorted((row["similarity"] for row in similar), reverse=True))
        self.assertEqual(similar[0]["group"].name, "Group A2")  # same variation of the family: identical techniques
        self.assertEqual(response.context["technique_count"], 6)  # T1002.001 counts as T1002, already used

    def test_a_group_with_too_few_techniques_explains_why_it_has_no_cluster(self):
        response = self.client.get(reverse("groups:detail", args=[self.groups["SMALL"].group_id]))
        self.assertContains(response, "Not clustered: 3 known techniques, fewer than 5")

    def test_unknown_group_gives_404(self):
        self.assertEqual(self.client.get(reverse("groups:detail", args=["G9999"])).status_code, 404)

    def test_analysts_and_cisos_only(self):
        self.assertContains(self.client.get(reverse("home")), "Threat groups")
        self.client.force_login(make_user("ciso", Role.CISO))
        self.assertEqual(self.client.get(reverse("groups:list")).status_code, 200)
        self.client.force_login(make_user("admin", Role.ADMIN))
        self.assertEqual(self.client.get(reverse("groups:list")).status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.get(reverse("groups:list")).status_code, 302)
