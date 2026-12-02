import logging

from django.http import Http404

from audit.models import record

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
        incident = Incident.objects.filter(pk=pk).first()
        if incident:
            security_log.warning(
                "IDOR attempt blocked: user=%s tried incident=%s", user.username, pk
            )
            record(user, "IDOR_BLOCKED", incident,
                   f"Tried to open {incident.reference} reported by {incident.reporter.username}")
        raise Http404("Incident not found")
