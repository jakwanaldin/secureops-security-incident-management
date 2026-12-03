from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):

    class Role(models.TextChoices):
        EMPLOYEE = "EMPLOYEE", "Employee"
        ANALYST = "ANALYST", "Security Analyst"
        ADMIN = "ADMIN", "Administrator"

    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.EMPLOYEE,
    )

    @property
    def is_employee(self):
        return self.role == self.Role.EMPLOYEE

    @property
    def is_analyst(self):
        return self.role == self.Role.ANALYST

    @property
    def is_app_admin(self):
        return self.role == self.Role.ADMIN

    @property
    def is_security_staff(self):
        return self.role in (self.Role.ANALYST, self.Role.ADMIN)

    def __str__(self):
        return self.username


class FailedLogin(models.Model):
    username = models.CharField(max_length=150, db_index=True)
    ip_address = models.CharField(max_length=45)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
