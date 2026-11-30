import logging

from django.http import Http404

from .models import Incident

security_log = logging.getLogger("secureops.security")


def incidents_visible_to(user):
    if user.is_security_staff:
        return Incident.objects.all()
    return Incident.objects.filter(reporter=user)


def get_incident_for_user(user, pk):
    try:
        return incidents_visible_to(user).select_related("reporter", "assigned_to").get(pk=pk)
    except Incident.DoesNotExist:
        if Incident.objects.filter(pk=pk).exists():
            security_log.warning(
                "IDOR attempt blocked: user=%s tried incident=%s", user.username, pk
            )
        raise Http404("Incident not found")
