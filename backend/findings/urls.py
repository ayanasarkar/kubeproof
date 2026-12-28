from django.urls import path

from . import views

urlpatterns = [
    path("analyze/", views.analyze_view),
    path("findings/", views.finding_list),
    path("findings/<int:pk>/", views.finding_detail),
    path("findings/<int:pk>/report/", views.finding_report),
    path("health/", views.health),
    path("samples/", views.sample_list),
    path("registry/", views.registry_list),
    path("registry/challenge/", views.registry_challenge),
    path("registry/<int:pk>/", views.registry_detail),
]
