from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from accounts.forms import LockoutAuthenticationForm

urlpatterns = [
    path("login/", auth_views.LoginView.as_view(
        redirect_authenticated_user=True, authentication_form=LockoutAuthenticationForm), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("incidents/", include("incidents.urls")),
    path("access-requests/", include("access_requests.urls")),
    path("users/", include("accounts.urls")),
    path("audit/", include("audit.urls")),
    path("notifications/", include("notifications.urls")),
    path("django-admin/", admin.site.urls),
    path("", include("dashboard.urls")),
]
