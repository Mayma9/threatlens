from django.urls import path

from . import campaign_views

app_name = "campaigns"

urlpatterns = [
    path("", campaign_views.CampaignAlertListView.as_view(), name="list"),
]
