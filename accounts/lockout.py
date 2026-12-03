from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from .models import FailedLogin


def recent_failures(username):
    since = timezone.now() - timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    return FailedLogin.objects.filter(username__iexact=username, created_at__gte=since)


def is_locked(username):
    return recent_failures(username).count() >= settings.LOGIN_MAX_ATTEMPTS


def clear_failures(username):
    FailedLogin.objects.filter(username__iexact=username).delete()
