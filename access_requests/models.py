from django.conf import settings
from django.core.validators import MinLengthValidator
from django.db import models


class AccessRequest(models.Model):
    class AccessLevel(models.TextChoices):
        READ = "READ", "Read only"
        WRITE = "WRITE", "Read and write"
        ADMIN = "ADMIN", "Administrator"

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        APPROVED = "APPROVED", "Approved"
        REJECTED = "REJECTED", "Rejected"

    resource = models.CharField(max_length=120, validators=[MinLengthValidator(2)])
    access_level = models.CharField(max_length=10, choices=AccessLevel.choices, default=AccessLevel.READ)
    reason = models.TextField(max_length=2000, validators=[MinLengthValidator(10)])
    requester = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="access_requests",
    )
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_access_requests",
    )
    review_comment = models.TextField(max_length=2000, blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.reference}: {self.resource}"

    @property
    def reference(self):
        return f"REQ-{self.pk:04d}"

    @property
    def is_pending(self):
        return self.status == self.Status.PENDING
