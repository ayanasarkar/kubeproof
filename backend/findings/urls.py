from django.urls import path

from . import views

urlpatterns = [
    path("analyze/", views.analyze_view),
    # Moyukh: add findings/, findings/<int:pk>/ and findings/<int:pk>/report/ here
]
