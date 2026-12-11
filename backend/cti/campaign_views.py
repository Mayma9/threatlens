"""Campaign alerts (M4, #26): malware families that got many more new IOCs than usual on ThreatFox, a possible
campaign. Analysts and CISOs.

Counts only: the IOC values are never shown (risk R9). The alerts are written by the pipeline with the active M4
version (ml/campaigns.py), the most new IOCs first.
"""

from datetime import timedelta
from urllib.parse import urlencode

from django.core.paginator import Paginator
from django.shortcuts import render
from django.utils import timezone
from django.views import View

from accounts.models import Role
from accounts.permissions import RoleRequiredMixin
from ml.campaigns import active_campaign_model
from ml.models import CampaignAlert

PAGE_SIZE = 50
PERIODS = [("7", "Last 7 days", 7), ("30", "Last 30 days", 30), ("all", "Every alert", None)]
DEFAULT_PERIOD = "30"
SHOWN_TYPES = 2  # threat types and IOC types shown per alert, the largest first
LABELS = {"botnet_cc": "botnet C&C", "payload_delivery": "payload delivery", "ip:port": "IP:port"}


def top(counts: dict) -> list[tuple[str, int]]:
    """The largest counts first, with readable names (PostgreSQL jsonb does not keep the order of the keys)."""
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:SHOWN_TYPES]
    return [(LABELS.get(name, name.replace("_", " ")), count) for name, count in ordered]


class CampaignAlertListView(RoleRequiredMixin, View):
    allowed_roles = [Role.ANALYST]
    template_name = "cti/campaign_list.html"

    def get(self, request):
        days_back = {key: days for key, _, days in PERIODS}
        period = request.GET.get("period", DEFAULT_PERIOD)
        if period not in days_back:
            period = DEFAULT_PERIOD
        query = " ".join(request.GET.get("q", "").split())

        alerts = CampaignAlert.objects.all()  # the most new IOCs first (Meta.ordering)
        if days_back[period]:
            alerts = alerts.filter(end_day__gte=timezone.now().date() - timedelta(days=days_back[period]))
        if query:
            alerts = alerts.filter(family__icontains=query)
        page = Paginator(alerts, PAGE_SIZE).get_page(request.GET.get("page"))
        rows = [(alert, top(alert.threat_types), top(alert.ioc_types)) for alert in page.object_list]

        filters = {"q": query, "period": period if period != DEFAULT_PERIOD else ""}
        context = {
            "page": page,
            "rows": rows,
            "query": query,
            "period": period,
            "periods": [(key, label) for key, label, _ in PERIODS],
            "query_string": urlencode({key: value for key, value in filters.items() if value}),
            "total": CampaignAlert.objects.count(),
            "model": active_campaign_model(),
        }
        return render(request, self.template_name, context)
