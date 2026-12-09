"""Threat groups of MITRE ATT&CK with the cluster of similar groups (US17, FR-13, model M3). Analysts and CISOs."""

from urllib.parse import urlencode

from django.core.paginator import Paginator
from django.db.models import Count, Q, TextField
from django.db.models.functions import Cast, Lower
from django.shortcuts import get_object_or_404, render
from django.views import View

from accounts.models import Role
from accounts.permissions import RoleRequiredMixin
from ml import m3
from ml.clustering import active_clustering, cluster_summary

from .models import Technique, ThreatGroup

PAGE_SIZE = 50
NOT_CLUSTERED = "none"


def parent_techniques(group: ThreatGroup) -> set[str]:
    """Techniques of a group as M3 sees them: a sub-technique counts as its parent technique."""
    return {m3.parent(technique.technique_id) for technique in group.techniques.all()}


class ThreatGroupListView(RoleRequiredMixin, View):
    allowed_roles = [Role.ANALYST]
    template_name = "cti/group_list.html"

    def get(self, request):
        query = " ".join(request.GET.get("q", "").split())
        cluster = request.GET.get("cluster", "")
        groups = (
            ThreatGroup.objects.annotate(
                aliases_text=Cast("aliases", TextField()),
                technique_count=Count("techniques", distinct=True),
                software_count=Count("software", distinct=True),
            )
            .order_by(Lower("name"))
        )
        if query:
            groups = groups.filter(Q(name__icontains=query) | Q(group_id__iexact=query) | Q(aliases_text__icontains=query))
        if cluster == NOT_CLUSTERED:
            groups = groups.filter(cluster_id=None)
        elif cluster.isdigit():
            groups = groups.filter(cluster_id=int(cluster))

        clusters = (ThreatGroup.objects.exclude(cluster_id=None).values("cluster_id")
                    .annotate(size=Count("id")).order_by("cluster_id"))
        page = Paginator(groups, PAGE_SIZE).get_page(request.GET.get("page"))
        filters = {key: value for key, value in (("q", query), ("cluster", cluster)) if value}
        model = active_clustering()
        context = {
            "page": page,
            "query": query,
            "cluster": cluster,
            "clusters": clusters,
            "not_clustered": NOT_CLUSTERED,
            "query_string": urlencode(filters),
            "total": ThreatGroup.objects.count(),
            "model": model,
        }
        return render(request, self.template_name, context)


class ThreatGroupDetailView(RoleRequiredMixin, View):
    """A group: aliases, ATT&CK techniques, software, and the other groups of its cluster by similarity (FR-13)."""

    allowed_roles = [Role.ANALYST]
    template_name = "cti/group_detail.html"

    def get(self, request, group_id):
        group = get_object_or_404(
            ThreatGroup.objects.prefetch_related("techniques", "software"), group_id=group_id.strip().upper()
        )
        techniques = parent_techniques(group)
        model = active_clustering()
        similar, signature, summary = [], [], None
        if group.cluster_id is not None:
            members = (ThreatGroup.objects.filter(cluster_id=group.cluster_id).exclude(pk=group.pk)
                       .prefetch_related("techniques"))
            for member in members:
                theirs = parent_techniques(member)
                similar.append({"group": member, "similarity": m3.similarity(techniques, theirs),
                                "shared": len(techniques & theirs), "techniques": len(theirs)})
            similar.sort(key=lambda row: (-row["similarity"], row["group"].name.lower()))
            summary = cluster_summary(model).get(group.cluster_id)
            if summary:
                names = dict(Technique.objects.filter(technique_id__in=summary["signature"])
                             .values_list("technique_id", "name"))
                signature = [{"technique_id": tid, "name": names.get(tid, ""), "used_here": tid in techniques}
                             for tid in summary["signature"]]
        context = {
            "group": group,
            "techniques": sorted(group.techniques.all(), key=lambda t: t.technique_id),
            "software": sorted(group.software.all(), key=lambda s: (s.kind, s.name.lower())),
            "technique_count": len(techniques),
            "min_techniques": m3.MIN_TECHNIQUES,
            "similar": similar,
            "signature": signature,
            "model": model,
            "attack_url": f"https://attack.mitre.org/groups/{group.group_id}/",
        }
        return render(request, self.template_name, context)
