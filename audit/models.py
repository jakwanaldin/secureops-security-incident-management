from django.conf import settings
from django.db import models


class AuditLog(models.Model):
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name="audit_entries",
    )
    actor_username = models.CharField(max_length=150)
    action = models.CharField(max_length=50)
    target_type = models.CharField(max_length=50)
    target_id = models.PositiveIntegerField(null=True, blank=True)
    description = models.CharField(max_length=255, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]

    def __str__(self):
        return f"{self.timestamp:%Y-%m-%d %H:%M} {self.actor_username} {self.action}"


def record(actor, action, target, description=""):
    return AuditLog.objects.create(
        actor=actor,
        actor_username=getattr(actor, "username", "system"),
        action=action,
        target_type=target.__class__.__name__ if target is not None else "",
        target_id=getattr(target, "pk", None),
        description=description[:255],
    )
