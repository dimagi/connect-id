"""connectid URL Configuration

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/4.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path, re_path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""

from django.contrib import admin
from django.urls import include, path, re_path
from django.views.generic import TemplateView

from . import views

# admin.site is project-level state, so the project — not an app's admin module — owns this.
# The template adds the "Unlock user" entry point to the index for superusers.
admin.site.index_template = "admin/personalid_admin_index.html"

urlpatterns = [
    path("users/", include("users.urls")),
    path("messaging/", include("messaging.urls")),
    path("identity/", include("identity.urls")),
    path("toggles/", include("flags.urls")),
    path("admin/", admin.site.urls),
    path("o/", include("oauth2_provider.urls", namespace="oauth2_provider")),
    path("hq_invite/", TemplateView.as_view(template_name="connectid/deeplink.html"), name="deeplink"),
    path(".well-known/assetlinks.json", views.assetlinks_json, name="assetlinks_json"),
    re_path(r"^up/?$", views.up, name="up"),
    path("status/", views.HealthCheck.as_view(), name="health_check"),
    path("status/<slug:subset>/", views.HealthCheck.as_view(), name="health_check_subset"),
]
