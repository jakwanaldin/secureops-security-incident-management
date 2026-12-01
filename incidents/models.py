from django.conf import settings
from django.core.validators import MinLengthValidator
from django.db import models


class Incident(models.Model):
    class Category(models.TextChoices):
        PHISHING = "PHISHING", "Phishing"
        SUSPICIOUS_ACCOUNT = "SUSPICIOUS_ACCOUNT", "Suspicious account activity"
        MALWARE = "MALWARE", "Malware"
        UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS", "Unauthorized access"
        DATA_EXPOSURE = "DATA_EXPOSURE", "Data exposure"
        LOST_DEVICE = "LOST_DEVICE", "Lost or stolen device"
        OTHER = "OTHER", "Other"

    class Severity(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"
        CRITICAL = "CRITICAL", "Critical"

    class Status(models.TextChoices):
        NEW = "NEW", "New"
        UNDER_REVIEW = "UNDER_REVIEW", "Under review"
        IN_PROGRESS = "IN_PROGRESS", "In progress"
        RESOLVED = "RESOLVED", "Resolved"

    title = models.CharField(max_length=200, validators=[MinLengthValidator(5)])
    description = models.TextField(max_length=5000, validators=[MinLengthValidator(10)])
    category = models.CharField(max_length=30, choices=Category.choices)
    other_category = models.CharField(max_length=60, blank=True)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.LOW)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW)
    reporter = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="reported_incidents",
    )
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_incidents",
    )
    resolution_notes = models.TextField(max_length=5000, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"INC-{self.pk}: {self.title}"

    @property
    def category_label(self):
        if self.category == self.Category.OTHER and self.other_category:
            return f"Other: {self.other_category}"
        return self.get_category_display()

    @property
    def reference(self):
        return f"INC-{self.pk:04d}"

    def can_be_edited_by_reporter(self):
        return self.status == self.Status.NEW


class IncidentNote(models.Model):
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="incident_notes")
    body = models.TextField(max_length=2000, validators=[MinLengthValidator(2)])
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        return f"Note on {self.incident_id} by {self.author_id}"
