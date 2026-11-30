from django.core.exceptions import PermissionDenied
from django.http import HttpResponse
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse

from .models import User
from .permissions import admin_required, security_staff_required

PASSWORD = "Correct-Horse-Battery-42"


class AuthenticationTests(TestCase):

    def setUp(self):
        self.user = User.objects.create_user("alice", password=PASSWORD)

    def test_new_user_defaults_to_employee(self):
        self.assertEqual(self.user.role, User.Role.EMPLOYEE)

    def test_password_is_hashed(self):
        self.assertNotEqual(self.user.password, PASSWORD)
        self.assertTrue(self.user.password.startswith("pbkdf2_sha256$"))

    def test_login_with_valid_credentials(self):
        response = self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        self.assertRedirects(response, reverse("dashboard:home"))

    def test_login_with_invalid_credentials_shows_generic_error(self):
        response = self.client.post(reverse("login"), {"username": "alice", "password": "wrong"})
        self.assertContains(response, "Invalid username or password.")
        response = self.client.post(reverse("login"), {"username": "nobody", "password": "wrong"})
        self.assertContains(response, "Invalid username or password.")

    def test_dashboard_requires_login(self):
        response = self.client.get(reverse("dashboard:home"))
        self.assertRedirects(response, f"{reverse('login')}?next=/")

    def test_session_key_changes_on_login(self):
        self.client.get(reverse("login"))
        self.client.session.save()
        before = self.client.session.session_key
        self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        self.assertNotEqual(before, self.client.session.session_key)

    def test_logout_requires_post(self):
        self.client.login(username="alice", password=PASSWORD)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        self.client.post(reverse("logout"))
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.status_code, 302)

    def test_login_form_requires_csrf_token(self):
        client = self.client_class(enforce_csrf_checks=True)
        response = client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        self.assertEqual(response.status_code, 403)


class SecurityHeaderTests(TestCase):
    def test_security_headers_present(self):
        response = self.client.get(reverse("login"))
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])

    def test_session_cookie_is_httponly(self):
        User.objects.create_user("bob", password=PASSWORD)
        response = self.client.post(reverse("login"), {"username": "bob", "password": PASSWORD})
        cookie = response.cookies["sessionid"]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")


@override_settings(ROOT_URLCONF="config.urls")
class RoleDecoratorTests(TestCase):

    def setUp(self):
        self.factory = RequestFactory()
        self.employee = User.objects.create_user("emp", password=PASSWORD)
        self.analyst = User.objects.create_user("ana", password=PASSWORD, role=User.Role.ANALYST)
        self.admin = User.objects.create_user("adm", password=PASSWORD, role=User.Role.ADMIN)

        def view(request):
            return HttpResponse("ok")

        self.staff_view = security_staff_required(view)
        self.admin_view = admin_required(view)

    def call(self, view, user):
        request = self.factory.get("/protected/")
        request.user = user
        return view(request)

    def test_employee_blocked_from_staff_and_admin_views(self):
        with self.assertRaises(PermissionDenied):
            self.call(self.staff_view, self.employee)
        with self.assertRaises(PermissionDenied):
            self.call(self.admin_view, self.employee)

    def test_analyst_allowed_staff_view_but_not_admin_view(self):
        self.assertEqual(self.call(self.staff_view, self.analyst).status_code, 200)
        with self.assertRaises(PermissionDenied):
            self.call(self.admin_view, self.analyst)

    def test_admin_allowed_everywhere(self):
        self.assertEqual(self.call(self.staff_view, self.admin).status_code, 200)
        self.assertEqual(self.call(self.admin_view, self.admin).status_code, 200)
