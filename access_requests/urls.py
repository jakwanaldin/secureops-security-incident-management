from django.urls import path

from . import views

app_name = "access_requests"

urlpatterns = [
    path("", views.request_list, name="list"),
    path("new/", views.request_create, name="create"),
    path("<int:pk>/", views.request_detail, name="detail"),
    path("<int:pk>/review/", views.request_review, name="review"),
]
