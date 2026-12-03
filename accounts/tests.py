from datetime import timedelta

from django.core.exceptions import PermissionDenied
from django.http import HttpResponse
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from audit.models import AuditLog

from .models import FailedLogin, User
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


class UserManagementTests(TestCase):
    def setUp(self):
        self.employee = User.objects.create_user("emp", password=PASSWORD)
        self.analyst = User.objects.create_user("ana", password=PASSWORD, role=User.Role.ANALYST)
        self.admin = User.objects.create_user("adm", password=PASSWORD, role=User.Role.ADMIN)

    def test_only_admin_can_open_user_management(self):
        for user, expected in [(self.employee, 403), (self.analyst, 403), (self.admin, 200)]:
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("accounts:user_list")).status_code, expected)

    def test_employee_cannot_promote_themselves(self):
        self.client.force_login(self.employee)
        response = self.client.post(reverse("accounts:user_edit", args=[self.employee.pk]),
                                    {"role": "ADMIN", "is_active": "on"})
        self.assertEqual(response.status_code, 403)
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.role, User.Role.EMPLOYEE)

    def test_admin_changes_role_and_it_is_audited(self):
        from audit.models import AuditLog

        self.client.force_login(self.admin)
        self.client.post(reverse("accounts:user_edit", args=[self.employee.pk]), {"role": "ANALYST", "is_active": "on"})
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.role, User.Role.ANALYST)
        self.assertTrue(AuditLog.objects.filter(action="USER_ROLE_CHANGED", target_id=self.employee.pk).exists())

    def test_admin_cannot_demote_or_disable_self(self):
        self.client.force_login(self.admin)
        self.client.post(reverse("accounts:user_edit", args=[self.admin.pk]), {"role": "EMPLOYEE", "is_active": "on"})
        self.client.post(reverse("accounts:user_edit", args=[self.admin.pk]), {"role": "ADMIN"})
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.role, User.Role.ADMIN)
        self.assertTrue(self.admin.is_active)

    def test_weak_password_rejected_on_create(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("accounts:user_create"), {
            "username": "newuser", "role": "EMPLOYEE", "password1": "password123", "password2": "password123",
        })
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username="newuser").exists())

    def test_admin_creates_user_with_hashed_password(self):
        self.client.force_login(self.admin)
        self.client.post(reverse("accounts:user_create"), {
            "username": "newuser", "role": "ANALYST", "password1": PASSWORD, "password2": PASSWORD,
        })
        user = User.objects.get(username="newuser")
        self.assertEqual(user.role, User.Role.ANALYST)
        self.assertTrue(user.password.startswith("pbkdf2_sha256$"))

    def test_disabled_user_cannot_log_in(self):
        self.employee.is_active = False
        self.employee.save()
        response = self.client.post(reverse("login"), {"username": "emp", "password": PASSWORD})
        self.assertContains(response, "Invalid username or password.")


class LoginLockoutTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice", password=PASSWORD)
        self.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.Role.ADMIN)

    def fail(self, times, username="alice"):
        for _ in range(times):
            self.client.post(reverse("login"), {"username": username, "password": "wrong-password"})

    def login(self, username="alice"):
        return self.client.post(reverse("login"), {"username": username, "password": PASSWORD})

    def test_four_failures_do_not_lock(self):
        self.fail(4)
        self.assertRedirects(self.login(), reverse("dashboard:home"))

    def test_five_failures_lock_even_with_correct_password(self):
        self.fail(5)
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Too many failed attempts. Try again in 15 minutes.")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_lockout_is_audited_once(self):
        self.fail(7)
        self.assertEqual(AuditLog.objects.filter(action="ACCOUNT_LOCKED").count(), 1)
        self.assertIn("alice", AuditLog.objects.get(action="ACCOUNT_LOCKED").description)

    def test_lock_expires(self):
        self.fail(5)
        FailedLogin.objects.update(created_at=timezone.now() - timedelta(minutes=16))
        self.assertRedirects(self.login(), reverse("dashboard:home"))

    def test_success_resets_counter(self):
        self.fail(4)
        self.login()
        self.client.post(reverse("logout"))
        self.fail(4)
        self.assertRedirects(self.login(), reverse("dashboard:home"))

    def test_unknown_username_gets_same_lockout(self):
        self.fail(5, username="ghost")
        response = self.login(username="ghost")
        self.assertContains(response, "Too many failed attempts.")

    def test_admin_can_unlock(self):
        self.fail(5)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("accounts:user_list")), "Locked")
        self.client.post(reverse("accounts:user_unlock", args=[self.user.pk]))
        self.assertTrue(AuditLog.objects.filter(action="ACCOUNT_UNLOCKED").exists())
        self.client.logout()
        self.assertRedirects(self.login(), reverse("dashboard:home"))

    def test_employee_cannot_unlock(self):
        self.fail(5)
        other = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(other)
        response = self.client.post(reverse("accounts:user_unlock", args=[self.user.pk]))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(FailedLogin.objects.filter(username="alice").count(), 5)
