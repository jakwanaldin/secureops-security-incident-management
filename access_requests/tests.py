from django.test import TestCase
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog

from .models import AccessRequest

PASSWORD = "Correct-Horse-Battery-42"


class AccessRequestTests(TestCase):
    def setUp(self):
        self.emp1 = User.objects.create_user("employee1", password=PASSWORD)
        self.emp2 = User.objects.create_user("employee2", password=PASSWORD)
        self.analyst = User.objects.create_user("analyst1", password=PASSWORD, role=User.Role.ANALYST)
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

    def test_analyst_cannot_approve_own_request(self):
        own = AccessRequest.objects.create(resource="Firewall console", reason="Need it for my investigation.",
                                           requester=self.analyst)
        response = self.review(self.analyst, own.pk)
        self.assertEqual(response.status_code, 403)
        own.refresh_from_db()
        self.assertEqual(own.status, AccessRequest.Status.PENDING)
        self.review(self.analyst2, own.pk)
        own.refresh_from_db()
        self.assertEqual(own.status, AccessRequest.Status.APPROVED)

    def test_analyst_approves_request(self):
        response = self.review(self.analyst, self.req.pk)
        self.assertRedirects(response, reverse("access_requests:detail", args=[self.req.pk]))
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.APPROVED)
        self.assertEqual(self.req.reviewer, self.analyst)
        self.assertIsNotNone(self.req.reviewed_at)
        self.assertTrue(AuditLog.objects.filter(action="ACCESS_REQUEST_APPROVED", target_id=self.req.pk).exists())

    def test_reject_requires_comment(self):
        self.review(self.analyst, self.req.pk, decision="REJECTED", comment="")
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.PENDING)

    def test_decision_cannot_be_changed_afterwards(self):
        self.review(self.analyst, self.req.pk, decision="REJECTED", comment="Not justified")
        self.review(self.analyst2, self.req.pk, decision="APPROVED")
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, AccessRequest.Status.REJECTED)
        self.assertEqual(self.req.reviewer, self.analyst)

    def test_invalid_decision_value_rejected(self):
        self.review(self.analyst, self.req.pk, decision="PENDING")
        self.req.refresh_from_db()
        self.assertIsNone(self.req.reviewer)

    def test_review_requires_post_and_csrf(self):
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.get(reverse("access_requests:review", args=[self.req.pk])).status_code, 405)
        client = self.client_class(enforce_csrf_checks=True)
        client.force_login(self.analyst)
        response = client.post(reverse("access_requests:review", args=[self.req.pk]), {"decision": "APPROVED"})
        self.assertEqual(response.status_code, 403)
