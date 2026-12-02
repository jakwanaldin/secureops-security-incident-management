from django.contrib.auth.decorators import login_required
from django.shortcuts import render

from access_requests.models import AccessRequest
from access_requests.views import requests_visible_to
from audit.models import AuditLog
from incidents.access import incidents_visible_to
from incidents.models import Incident


@login_required
def home(request):
    visible = incidents_visible_to(request.user)
    open_incidents = visible.exclude(status=Incident.Status.RESOLVED)
    requests = requests_visible_to(request.user)

    stats = {
        "total": visible.count(),
        "open": open_incidents.count(),
        "critical": open_incidents.filter(severity=Incident.Severity.CRITICAL).count(),
        "resolved": visible.filter(status=Incident.Status.RESOLVED).count(),
        "pending_requests": requests.filter(status=AccessRequest.Status.PENDING).count(),
        "unassigned": open_incidents.filter(assigned_to__isnull=True).count(),
    }

    total_open = stats["open"] or 1
    severity_breakdown = [
        {
            "value": value,
            "label": label,
            "count": open_incidents.filter(severity=value).count(),
        }
        for value, label in reversed(Incident.Severity.choices)
    ]
    for row in severity_breakdown:
        row["percent"] = round(row["count"] * 100 / total_open)

    context = {
        "stats": stats,
        "severity_breakdown": severity_breakdown,
        "recent": visible.select_related("reporter", "assigned_to")[:8],
        "my_requests": requests.filter(requester=request.user)[:5],
    }
    if request.user.is_app_admin:
        context["activity"] = AuditLog.objects.all()[:6]
    if request.user.is_security_staff:
        queue = requests.filter(status=AccessRequest.Status.PENDING).exclude(requester=request.user)
        if not request.user.is_app_admin:
            queue = queue.exclude(access_level=AccessRequest.AccessLevel.ADMIN)
        context["pending_queue"] = queue.select_related("requester")[:5]
    return render(request, "dashboard/home.html", context)
