import logging

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver

security_log = logging.getLogger("secureops.security")


def client_ip(request):
    if request is None:
        return "unknown"
    return request.META.get("REMOTE_ADDR", "unknown")


@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs):
    security_log.info("Login success: user=%s ip=%s", user.username, client_ip(request))


@receiver(user_logged_out)
def on_logout(sender, request, user, **kwargs):
    name = user.username if user else "anonymous"
    security_log.info("Logout: user=%s ip=%s", name, client_ip(request))


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    security_log.warning(
        "Login failed: username=%s ip=%s",
        credentials.get("username", "?"),
        client_ip(request),
    )
