from django.test import TestCase
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog
from notifications.models import Notification

from .models import AccessRequest

PASSWORD = "Correct-Horse-Battery-42"


class AccessRequestTests(TestCase):
    def setUp(self):
        self.emp1 = User.objects.create_user("employee1", password=PASSWORD)
        self.emp2 = User.objects.create_user("employee2", password=PASSWORD)
        self.analyst = User.objects.create_user("analyst1", password=PASSWORD, role=User.Role.ANALYST)
        self.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.Role.ADMIN)
        self.admin2 = User.objects.create_user("admin2", password=PASSWORD, role=User.Role.ADMIN)
        self.analyst2 = User.objects.create_user("analyst2", password=PASSWORD, role=User.Role.ANALYST)
        self.req = AccessRequest.objects.create(
            resource="Finance shared drive",
            access_level=AccessRequest.AccessLevel.READ,
            reason="Need to read the quarterly reports for the audit.",
            requester=self.emp1,
        )

    def review(self, user, pk, decision="APPROVED", comment="Looks fine"):
        self.client.force_login(user)
        return self.client.post(reverse("access_requests:review", args=[pk]),
                                {"decision": decision, "comment": comment})

    def test_employee_can_submit_request(self):
        self.client.force_login(self.emp2)
        self.client.post(reverse("access_requests:create"), {
            "resource": "HR system", "access_level": "WRITE",
            "reason": "I joined the HR team this week.", "status": "APPROVED",
        })
        req = AccessRequest.objects.latest("id")
        self.assertEqual(req.requester, self.emp2)
        self.assertEqual(req.status, AccessRequest.Status.PENDING)
        self.assertTrue(AuditLog.objects.filter(action="ACCESS_REQUEST_SUBMITTED").exists())

    def test_employee_cannot_see_another_employees_request(self):
        self.client.force_login(self.emp2)
        self.assertEqual(self.client.get(reverse("access_requests:detail", args=[self.req.pk])).status_code, 404)
        response = self.client.get(reverse("access_requests:list"))
        self.assertNotContains(response, "Finance shared drive")

    def test_employee_cannot_approve_any_request(self):
        response = self.review(self.emp1, self.req.pk)
        self.assertEqual(response.status_code, 403)
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.PENDING)

    def test_analyst_approves_read_request(self):
        response = self.review(self.analyst, self.req.pk)
        self.assertRedirects(response, reverse("access_requests:detail", args=[self.req.pk]))
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.APPROVED)
        self.assertEqual(self.req.reviewer, self.analyst)

    def test_analyst_cannot_approve_admin_access(self):
        for requester in (self.emp2, self.analyst2):
            req = AccessRequest.objects.create(resource="Domain controller", reason="Need full control of AD.",
                                               access_level=AccessRequest.AccessLevel.ADMIN, requester=requester)
            response = self.review(self.analyst, req.pk)
            self.assertEqual(response.status_code, 403)
            req.refresh_from_db()
            self.assertEqual(req.status, AccessRequest.Status.PENDING)
            page = self.client.get(reverse("access_requests:detail", args=[req.pk]))
            self.assertNotContains(page, "Save decision")
            self.assertContains(page, "Only an administrator can approve administrator access.")
            self.review(self.admin, req.pk)
            req.refresh_from_db()
            self.assertEqual(req.status, AccessRequest.Status.APPROVED)
        self.assertTrue(AuditLog.objects.filter(action="ACCESS_DENIED", actor_username="analyst1").exists())

    def test_analyst_cannot_approve_own_request(self):
        own = AccessRequest.objects.create(resource="Firewall console", reason="Need it for my investigation.",
                                           requester=self.analyst)
        self.assertEqual(self.review(self.analyst, own.pk).status_code, 403)
        page = self.client.get(reverse("access_requests:detail", args=[own.pk]))
        self.assertContains(page, "This is your own request, so someone else has to review it.")
        self.review(self.analyst2, own.pk)
        own.refresh_from_db()
        self.assertEqual(own.status, AccessRequest.Status.APPROVED)

    def test_admin_cannot_approve_own_request(self):
        own = AccessRequest.objects.create(resource="Firewall console", reason="Need it for my investigation.",
                                           requester=self.admin)
        response = self.review(self.admin, own.pk)
        self.assertEqual(response.status_code, 403)
        own.refresh_from_db()
        self.assertEqual(own.status, AccessRequest.Status.PENDING)
        self.review(self.admin2, own.pk)
        own.refresh_from_db()
        self.assertEqual(own.status, AccessRequest.Status.APPROVED)

    def test_admin_approves_request(self):
        response = self.review(self.admin, self.req.pk)
        self.assertRedirects(response, reverse("access_requests:detail", args=[self.req.pk]))
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.APPROVED)
        self.assertEqual(self.req.reviewer, self.admin)
        self.assertIsNotNone(self.req.reviewed_at)
        self.assertTrue(AuditLog.objects.filter(action="ACCESS_REQUEST_APPROVED", target_id=self.req.pk).exists())
        self.assertTrue(Notification.objects.filter(recipient=self.emp1, message__contains="approved").exists())

    def test_reject_requires_comment(self):
        self.review(self.admin, self.req.pk, decision="REJECTED", comment="")
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.PENDING)

    def test_decision_cannot_be_changed_afterwards(self):
        self.review(self.admin, self.req.pk, decision="REJECTED", comment="Not justified")
        self.review(self.admin2, self.req.pk, decision="APPROVED")
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.REJECTED)
        self.assertEqual(self.req.reviewer, self.admin)

    def test_reviewers_notified_of_new_request(self):
        self.client.force_login(self.emp2)
        self.client.post(reverse("access_requests:create"), {
            "resource": "HR system", "access_level": "WRITE", "reason": "I joined the HR team this week.",
        })
        req = AccessRequest.objects.latest("id")
        notified = set(Notification.objects.filter(message__contains=req.reference)
                       .values_list("recipient__username", flat=True))
        self.assertEqual(notified, {"admin1", "admin2", "analyst1", "analyst2"})

    def test_only_admins_notified_of_admin_level_request(self):
        self.client.force_login(self.emp2)
        self.client.post(reverse("access_requests:create"), {
            "resource": "Domain controller", "access_level": "ADMIN", "reason": "Need full control of AD.",
        })
        notified = set(Notification.objects.values_list("recipient__username", flat=True))
        self.assertEqual(notified, {"admin1", "admin2"})

    def test_admin_not_notified_of_own_request(self):
        self.client.force_login(self.admin)
        self.client.post(reverse("access_requests:create"), {
            "resource": "Backup server", "access_level": "ADMIN", "reason": "Restoring last night's backup.",
        })
        self.assertFalse(Notification.objects.filter(recipient=self.admin).exists())
        self.assertTrue(Notification.objects.filter(recipient=self.admin2).exists())

    def test_invalid_decision_value_rejected(self):
        self.review(self.admin, self.req.pk, decision="PENDING")
        self.req.refresh_from_db()
        self.assertIsNone(self.req.reviewer)

    def test_review_requires_post_and_csrf(self):
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse("access_requests:review", args=[self.req.pk])).status_code, 405)
        client = self.client_class(enforce_csrf_checks=True)
        client.force_login(self.admin)
        response = client.post(reverse("access_requests:review", args=[self.req.pk]), {"decision": "APPROVED"})
        self.assertEqual(response.status_code, 403)

    def test_blocked_attempts_are_audited(self):
        self.client.force_login(self.emp2)
        self.client.get(reverse("access_requests:detail", args=[self.req.pk]))
        self.assertTrue(AuditLog.objects.filter(action="IDOR_BLOCKED", actor_username="employee2").exists())
        own = AccessRequest.objects.create(resource="Firewall console", reason="Need it for my investigation.",
                                           requester=self.admin)
        self.review(self.admin, own.pk)
        self.assertTrue(AuditLog.objects.filter(action="SELF_APPROVAL_BLOCKED", target_id=own.pk).exists())
