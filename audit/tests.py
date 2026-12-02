from django.test import TestCase
from django.urls import reverse

from accounts.models import User

from .models import record

PASSWORD = "Correct-Horse-Battery-42"


class AuditSearchTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.Role.ADMIN)
        self.emp = User.objects.create_user("employee1", password=PASSWORD)
        record(self.emp, "IDOR_BLOCKED", None, "Tried to open INC-0004 reported by employee2")
        record(self.admin, "USER_ROLE_CHANGED", None, "employee2: EMPLOYEE -> ANALYST")
        self.client.force_login(self.admin)

    def search(self, q):
        return self.client.get(reverse("audit:list"), {"q": q})

    def test_search_by_user_action_and_details(self):
        self.assertEqual(len(self.search("employee1").context["page"].object_list), 1)
        self.assertEqual(len(self.search("idor").context["page"].object_list), 1)
        self.assertEqual(len(self.search("INC-0004").context["page"].object_list), 1)

    def test_no_match(self):
        response = self.search("nothing-like-this")
        self.assertContains(response, "No entries match")

    def test_sql_injection_text_is_just_text(self):
        response = self.search("' OR '1'='1")
        self.assertEqual(len(response.context["page"].object_list), 0)

    def test_search_is_escaped(self):
        response = self.search("<script>alert(1)</script>")
        self.assertNotContains(response, "<script>alert(1)</script>")

    def test_too_long_search_is_rejected(self):
        response = self.search("a" * 101)
        self.assertContains(response, "at most 100 characters")
        self.assertEqual(len(response.context["page"].object_list), 2)

    def test_employee_cannot_search_audit(self):
        self.client.force_login(self.emp)
        self.assertEqual(self.search("admin").status_code, 403)
