from django.urls import path

from . import views

app_name = "incidents"

urlpatterns = [
    path("", views.incident_list, name="list"),
    path("new/", views.incident_create, name="create"),
    path("<int:pk>/", views.incident_detail, name="detail"),
    path("<int:pk>/edit/", views.incident_edit, name="edit"),
    path("<int:pk>/notes/", views.incident_add_note, name="add_note"),
    path("<int:pk>/triage/", views.incident_triage, name="triage"),
    path("<int:pk>/delete/", views.incident_delete, name="delete"),
]
