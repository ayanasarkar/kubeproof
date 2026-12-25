from django.urls import include, path

urlpatterns = [path("api/", include("findings.urls"))]

handler404 = "findings.http.not_found"
