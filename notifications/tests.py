from django.test import TestCase
from django.urls import reverse

from accounts.models import User

from .models import Notification, notify

PASSWORD = "Correct-Horse-Battery-42"


class NotificationTests(TestCase):
    def setUp(self):
        self.emp1 = User.objects.create_user("employee1", password=PASSWORD)
        self.emp2 = User.objects.create_user("employee2", password=PASSWORD)
        notify([self.emp1], "Your incident INC-0001 has been resolved.", "/incidents/1/")
        self.note = Notification.objects.get()

    def test_unread_count_in_sidebar(self):
        self.client.force_login(self.emp1)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.context["unread_notifications"], 1)

    def test_user_sees_only_own_notifications(self):
        self.client.force_login(self.emp2)
        response = self.client.get(reverse("notifications:list"))
        self.assertNotContains(response, "INC-0001")

    def test_cannot_open_another_users_notification(self):
        self.client.force_login(self.emp2)
        response = self.client.post(reverse("notifications:open", args=[self.note.pk]))
        self.assertEqual(response.status_code, 404)
        self.note.refresh_from_db()
        self.assertFalse(self.note.is_read)

    def test_open_marks_read_and_redirects(self):
        self.client.force_login(self.emp1)
        response = self.client.post(reverse("notifications:open", args=[self.note.pk]))
        self.assertRedirects(response, "/incidents/1/", fetch_redirect_response=False)
        self.note.refresh_from_db()
        self.assertTrue(self.note.is_read)

    def test_external_link_is_not_followed(self):
        notify([self.emp1], "Bad link", "https://evil.example.com/")
        bad = Notification.objects.get(message="Bad link")
        self.client.force_login(self.emp1)
        response = self.client.post(reverse("notifications:open", args=[bad.pk]))
        self.assertRedirects(response, reverse("notifications:list"))

    def test_open_requires_post(self):
        self.client.force_login(self.emp1)
        response = self.client.get(reverse("notifications:open", args=[self.note.pk]))
        self.assertEqual(response.status_code, 405)

    def test_mark_all_read(self):
        self.client.force_login(self.emp1)
        self.client.post(reverse("notifications:read_all"))
        self.assertFalse(Notification.objects.filter(recipient=self.emp1, is_read=False).exists())
