from django.urls import path

from identity import views

urlpatterns = [
    path("applications/", views.ApplicationsView.as_view(), name="identity_applications"),
    path("actions/", views.ActionsView.as_view(), name="identity_actions"),
]
