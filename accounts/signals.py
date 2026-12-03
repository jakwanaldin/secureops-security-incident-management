import logging

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.conf import settings
from django.dispatch import receiver

from audit.models import record

from .lockout import clear_failures, recent_failures
from .models import FailedLogin

security_log = logging.getLogger("secureops.security")


def client_ip(request):
    if request is None:
        return "unknown"
    return request.META.get("REMOTE_ADDR", "unknown")


@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs):
    security_log.info("Login success: user=%s ip=%s", user.username, client_ip(request))
    clear_failures(user.username)


@receiver(user_logged_out)
def on_logout(sender, request, user, **kwargs):
    name = user.username if user else "anonymous"
    security_log.info("Logout: user=%s ip=%s", name, client_ip(request))


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    username = credentials.get("username", "")[:150]
    ip = client_ip(request)
    security_log.warning("Login failed: username=%s ip=%s", username, ip)
    FailedLogin.objects.create(username=username, ip_address=ip)
    if recent_failures(username).count() == settings.LOGIN_MAX_ATTEMPTS:
        security_log.warning("Account locked: username=%s ip=%s", username, ip)
        record(None, "ACCOUNT_LOCKED", None,
               f"{username} locked for {settings.LOGIN_LOCKOUT_MINUTES} minutes after "
               f"{settings.LOGIN_MAX_ATTEMPTS} failed logins from {ip}")
