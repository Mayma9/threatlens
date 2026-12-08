from django.urls import path

from . import group_views

app_name = "groups"

urlpatterns = [
    path("", group_views.ThreatGroupListView.as_view(), name="list"),
    path("<str:group_id>/", group_views.ThreatGroupDetailView.as_view(), name="detail"),
]
