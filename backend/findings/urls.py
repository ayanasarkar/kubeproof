from django.urls import path

from . import agentapi, views

urlpatterns = [
    path("analyze/", views.analyze_view),
    path("findings/", views.finding_list),
    path("findings/<int:pk>/", views.finding_detail),
    path("findings/<int:pk>/report/", views.finding_report),
    path("findings/<int:pk>/recheck/", views.finding_recheck),
    path("findings/<int:pk>/approve-kill/", views.finding_approve_kill),
    path("findings/<int:pk>/disclose/", views.finding_disclose),
    path("metrics/", views.metrics),
    path("ledger/verify/", views.ledger_verify),
    path("certificates/<str:public_id>/", views.certificate_view),
    path("keys/", views.server_keys),
    path("health/", views.health),
    path("samples/", views.sample_list),
    path("workspace/", views.workspace_view),
    path("workspace/keys/", views.api_keys),
    path("workspace/keys/<int:pk>/", views.api_key_detail),
    path("registry/", views.registry_list),
    path("registry/challenge/", views.registry_challenge),
    path("registry/<int:pk>/", views.registry_detail),
    path("registry/<int:pk>/agents/enrollment/", views.agent_enrollment),
    path("registry/<int:pk>/agents/<int:agent_pk>/", views.agent_detail),
    path("agent/enroll/", agentapi.enroll),
    path("agent/work/", agentapi.work),
    path("agent/report/", agentapi.report),
]
