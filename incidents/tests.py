from django.test import TestCase
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog

from .models import Incident

PASSWORD = "Correct-Horse-Battery-42"


class IncidentTestBase(TestCase):
    def setUp(self):
        self.emp1 = User.objects.create_user("employee1", password=PASSWORD)
        self.emp2 = User.objects.create_user("employee2", password=PASSWORD)
        self.analyst = User.objects.create_user("analyst1", password=PASSWORD, role=User.Role.ANALYST)
        self.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.Role.ADMIN)
        self.incident = Incident.objects.create(
            title="Phishing email received",
            description="Got an email asking for my password.",
            category=Incident.Category.PHISHING,
            reporter=self.emp1,
        )

    def login(self, user):
        self.client.force_login(user)

    def valid_data(self, **overrides):
        data = {
            "title": "Suspicious login alert",
            "description": "I received an alert about a login from another country.",
            "category": Incident.Category.SUSPICIOUS_ACCOUNT,
            "severity": Incident.Severity.MEDIUM,
        }
        data.update(overrides)
        return data


class IncidentFunctionalTests(IncidentTestBase):
    def test_employee_can_report_incident(self):
        self.login(self.emp1)
        response = self.client.post(reverse("incidents:create"), self.valid_data())
        incident = Incident.objects.latest("id")
        self.assertRedirects(response, reverse("incidents:detail", args=[incident.pk]))
        self.assertEqual(incident.reporter, self.emp1)
        self.assertEqual(incident.status, Incident.Status.NEW)
        self.assertTrue(AuditLog.objects.filter(action="INCIDENT_CREATED", target_id=incident.pk).exists())

    def test_employee_sees_only_own_incidents_in_list(self):
        Incident.objects.create(title="Other user's laptop", description="Laptop stolen from car.",
                                category=Incident.Category.LOST_DEVICE, reporter=self.emp2)
        self.login(self.emp1)
        response = self.client.get(reverse("incidents:list"))
        self.assertContains(response, "Phishing email received")
        self.assertNotContains(response, "Other user&#x27;s laptop")

    def test_reporter_can_edit_new_incident(self):
        self.login(self.emp1)
        response = self.client.post(reverse("incidents:edit", args=[self.incident.pk]),
                                    self.valid_data(title="Updated phishing title"))
        self.assertEqual(response.status_code, 302)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.title, "Updated phishing title")

    def test_reporter_can_delete_new_incident(self):
        self.login(self.emp1)
        self.client.post(reverse("incidents:delete", args=[self.incident.pk]))
        self.assertFalse(Incident.objects.filter(pk=self.incident.pk).exists())
        self.assertTrue(AuditLog.objects.filter(action="INCIDENT_DELETED").exists())

    def test_analyst_sees_all_and_can_triage(self):
        self.login(self.analyst)
        response = self.client.post(reverse("incidents:triage", args=[self.incident.pk]), {
            "category": Incident.Category.PHISHING,
            "severity": Incident.Severity.HIGH,
            "status": Incident.Status.IN_PROGRESS,
            "assigned_to": self.analyst.pk,
            "resolution_notes": "",
        })
        self.assertEqual(response.status_code, 302)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.severity, Incident.Severity.HIGH)
        self.assertEqual(self.incident.assigned_to, self.analyst)
        actions = set(AuditLog.objects.values_list("action", flat=True))
        self.assertIn("INCIDENT_STATUS_CHANGED", actions)
        self.assertIn("INCIDENT_ASSIGNED_TO_CHANGED", actions)

    def test_resolving_requires_notes(self):
        self.login(self.analyst)
        response = self.client.post(reverse("incidents:triage", args=[self.incident.pk]), {
            "category": Incident.Category.PHISHING, "severity": Incident.Severity.LOW,
            "status": Incident.Status.RESOLVED, "assigned_to": "", "resolution_notes": "",
        })
        self.assertEqual(response.status_code, 200)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, Incident.Status.NEW)


class IncidentAuthorizationTests(IncidentTestBase):
    def test_employee_cannot_view_another_employees_incident(self):
        self.login(self.emp2)
        response = self.client.get(reverse("incidents:detail", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 404)

    def test_employee_cannot_edit_another_employees_incident(self):
        self.login(self.emp2)
        response = self.client.post(reverse("incidents:edit", args=[self.incident.pk]),
                                    self.valid_data(title="Hacked title"))
        self.assertEqual(response.status_code, 404)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.title, "Phishing email received")

    def test_employee_cannot_delete_another_employees_incident(self):
        self.login(self.emp2)
        response = self.client.post(reverse("incidents:delete", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 404)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_employee_cannot_triage_even_own_incident(self):
        self.login(self.emp1)
        response = self.client.post(reverse("incidents:triage", args=[self.incident.pk]), {
            "category": Incident.Category.PHISHING, "severity": Incident.Severity.CRITICAL,
            "status": Incident.Status.RESOLVED, "resolution_notes": "self-closed",
        })
        self.assertEqual(response.status_code, 403)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, Incident.Status.NEW)

    def test_reporter_cannot_edit_after_triage_starts(self):
        self.incident.status = Incident.Status.UNDER_REVIEW
        self.incident.save()
        self.login(self.emp1)
        response = self.client.post(reverse("incidents:edit", args=[self.incident.pk]), self.valid_data())
        self.assertEqual(response.status_code, 403)

    def test_analyst_cannot_delete(self):
        self.login(self.analyst)
        response = self.client.post(reverse("incidents:delete", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 403)

    def test_admin_can_delete(self):
        self.login(self.admin)
        self.client.post(reverse("incidents:delete", args=[self.incident.pk]))
        self.assertFalse(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_mass_assignment_ignored(self):
        self.login(self.emp1)
        self.client.post(reverse("incidents:create"), self.valid_data(
            status=Incident.Status.RESOLVED, reporter=self.emp2.pk, assigned_to=self.analyst.pk))
        incident = Incident.objects.latest("id")
        self.assertEqual(incident.status, Incident.Status.NEW)
        self.assertEqual(incident.reporter, self.emp1)
        self.assertIsNone(incident.assigned_to)

    def test_employee_cannot_view_audit_log(self):
        self.login(self.emp1)
        self.assertEqual(self.client.get(reverse("audit:list")).status_code, 403)
        self.login(self.analyst)
        self.assertEqual(self.client.get(reverse("audit:list")).status_code, 403)
        self.login(self.admin)
        self.assertEqual(self.client.get(reverse("audit:list")).status_code, 200)

    def test_anonymous_user_redirected_to_login(self):
        response = self.client.get(reverse("incidents:detail", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("login"), response["Location"])


class IncidentInjectionTests(IncidentTestBase):
    def test_xss_payload_is_escaped(self):
        payload = "<script>alert('xss')</script>"
        self.login(self.emp1)
        self.client.post(reverse("incidents:create"),
                         self.valid_data(title=f"XSS test {payload}", description=f"Body {payload} end"))
        incident = Incident.objects.latest("id")
        response = self.client.get(reverse("incidents:detail", args=[incident.pk]))
        self.assertNotContains(response, payload)
        self.assertContains(response, "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;")

    def test_sql_injection_in_search_does_not_leak_records(self):
        Incident.objects.create(title="Secret of employee2", description="Should never be shown.",
                                category=Incident.Category.OTHER, reporter=self.emp2)
        self.login(self.emp1)
        for payload in ["' OR '1'='1", "' OR 1=1 --", "%' UNION SELECT username FROM accounts_user --"]:
            response = self.client.get(reverse("incidents:list"), {"q": payload})
            self.assertEqual(response.status_code, 200)
            self.assertNotContains(response, "Secret of employee2")

    def test_invalid_filter_value_is_rejected(self):
        self.login(self.analyst)
        response = self.client.get(reverse("incidents:list"), {"status": "NEW' OR 1=1 --"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Some filter values were not valid")

    def test_create_requires_csrf_token(self):
        client = self.client_class(enforce_csrf_checks=True)
        client.force_login(self.emp1)
        response = client.post(reverse("incidents:create"), self.valid_data())
        self.assertEqual(response.status_code, 403)

    def test_input_validation(self):
        self.login(self.emp1)
        before = Incident.objects.count()
        cases = [
            self.valid_data(title="x" * 201),
            self.valid_data(title="Hi"),
            self.valid_data(description="x" * 5001),
            self.valid_data(category="NOT_A_CATEGORY"),
            self.valid_data(severity="EXTREME"),
        ]
        for data in cases:
            response = self.client.post(reverse("incidents:create"), data)
            self.assertEqual(response.status_code, 200)
        self.assertEqual(Incident.objects.count(), before)


class IncidentNoteTests(IncidentTestBase):
    def test_reporter_and_analyst_can_add_notes(self):
        for user in (self.emp1, self.analyst):
            self.login(user)
            self.client.post(reverse("incidents:add_note", args=[self.incident.pk]), {"body": f"Update from {user}"})
        self.assertEqual(self.incident.notes.count(), 2)
        response = self.client.get(reverse("incidents:detail", args=[self.incident.pk]))
        self.assertContains(response, "Update from employee1")

    def test_other_employee_cannot_add_note(self):
        self.login(self.emp2)
        response = self.client.post(reverse("incidents:add_note", args=[self.incident.pk]), {"body": "sneaky"})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.incident.notes.count(), 0)

    def test_note_xss_is_escaped(self):
        self.login(self.emp1)
        self.client.post(reverse("incidents:add_note", args=[self.incident.pk]),
                         {"body": "<img src=x onerror=alert(1)>"})
        response = self.client.get(reverse("incidents:detail", args=[self.incident.pk]))
        self.assertNotContains(response, "<img src=x onerror=alert(1)>")
        self.assertContains(response, "&lt;img src=x onerror=alert(1)&gt;")


class DashboardTests(IncidentTestBase):
    def test_employee_dashboard_counts_only_own_incidents(self):
        Incident.objects.create(title="Critical for employee2", description="Ransomware on laptop.",
                                category=Incident.Category.MALWARE, severity=Incident.Severity.CRITICAL,
                                reporter=self.emp2)
        self.login(self.emp1)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.context["stats"]["total"], 1)
        self.assertEqual(response.context["stats"]["critical"], 0)
        self.assertNotContains(response, "Critical for employee2")
        self.assertNotIn("activity", response.context)

    def test_analyst_dashboard_shows_everything(self):
        Incident.objects.create(title="Critical for employee2", description="Ransomware on laptop.",
                                category=Incident.Category.MALWARE, severity=Incident.Severity.CRITICAL,
                                reporter=self.emp2)
        self.login(self.analyst)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.context["stats"]["total"], 2)
        self.assertEqual(response.context["stats"]["critical"], 1)


class OtherCategoryTests(IncidentTestBase):
    def test_other_needs_a_typed_category(self):
        self.login(self.emp1)
        before = Incident.objects.count()
        response = self.client.post(reverse("incidents:create"), self.valid_data(category="OTHER", other_category=""))
        self.assertContains(response, "Type the category when you choose Other.")
        self.assertEqual(Incident.objects.count(), before)

    def test_other_category_is_saved_and_shown(self):
        self.login(self.emp1)
        self.client.post(reverse("incidents:create"),
                         self.valid_data(category="OTHER", other_category="Suspicious phone call"))
        incident = Incident.objects.latest("id")
        self.assertEqual(incident.other_category, "Suspicious phone call")
        response = self.client.get(reverse("incidents:detail", args=[incident.pk]))
        self.assertContains(response, "Other: Suspicious phone call")

    def test_other_category_ignored_for_normal_categories(self):
        self.login(self.emp1)
        self.client.post(reverse("incidents:create"),
                         self.valid_data(category="PHISHING", other_category="should be dropped"))
        self.assertEqual(Incident.objects.latest("id").other_category, "")

    def test_other_category_length_and_xss(self):
        self.login(self.emp1)
        before = Incident.objects.count()
        self.client.post(reverse("incidents:create"), self.valid_data(category="OTHER", other_category="x" * 61))
        self.assertEqual(Incident.objects.count(), before)
        self.client.post(reverse("incidents:create"),
                         self.valid_data(category="OTHER", other_category="<script>alert(1)</script>"))
        response = self.client.get(reverse("incidents:detail", args=[Incident.objects.latest("id").pk]))
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;")


class UnassignedNoticeTests(IncidentTestBase):
    def test_analyst_sees_unassigned_count_and_notice(self):
        self.login(self.analyst)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.context["unassigned_count"], 1)
        self.assertContains(response, "1 incident waiting for an analyst.")

    def test_count_drops_after_assignment(self):
        self.incident.assigned_to = self.analyst
        self.incident.save()
        self.login(self.analyst)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.context["unassigned_count"], 0)
        self.assertNotContains(response, "waiting for an analyst")

    def test_employee_gets_no_notice(self):
        self.login(self.emp1)
        response = self.client.get(reverse("dashboard:home"))
        self.assertNotIn("unassigned_count", response.context)
        self.assertNotContains(response, "waiting for an analyst")

    def test_unassigned_filter(self):
        Incident.objects.create(title="Already assigned one", description="Handled by analyst.",
                                category=Incident.Category.OTHER, reporter=self.emp2, assigned_to=self.analyst)
        self.login(self.analyst)
        response = self.client.get(reverse("incidents:list"), {"unassigned": "on"})
        self.assertContains(response, "Phishing email received")
        self.assertNotContains(response, "Already assigned one")


class ActivityFeedTests(IncidentTestBase):
    def test_only_admin_sees_activity_feed(self):
        self.login(self.analyst)
        self.assertNotIn("activity", self.client.get(reverse("dashboard:home")).context)
        self.login(self.admin)
        self.assertIn("activity", self.client.get(reverse("dashboard:home")).context)


class DeniedAccessAuditTests(IncidentTestBase):
    def test_idor_attempt_is_audited(self):
        self.login(self.emp2)
        self.client.get(reverse("incidents:detail", args=[self.incident.pk]))
        entry = AuditLog.objects.get(action="IDOR_BLOCKED")
        self.assertEqual(entry.actor_username, "employee2")
        self.assertIn(self.incident.reference, entry.description)

    def test_missing_incident_is_not_audited(self):
        self.login(self.emp2)
        self.client.get(reverse("incidents:detail", args=[9999]))
        self.assertFalse(AuditLog.objects.filter(action="IDOR_BLOCKED").exists())

    def test_role_denial_is_audited(self):
        self.login(self.emp1)
        self.client.get(reverse("audit:list"))
        entry = AuditLog.objects.get(action="ACCESS_DENIED")
        self.assertEqual(entry.actor_username, "employee1")
        self.assertIn("/audit/", entry.description)

    def test_analyst_delete_attempt_is_audited(self):
        self.login(self.analyst)
        self.client.post(reverse("incidents:delete", args=[self.incident.pk]))
        self.assertTrue(AuditLog.objects.filter(action="ACCESS_DENIED", target_id=self.incident.pk).exists())
