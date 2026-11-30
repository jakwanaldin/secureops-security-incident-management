from django.contrib.auth.decorators import login_required
from django.shortcuts import render

from incidents.access import incidents_visible_to
from incidents.models import Incident


@login_required
def home(request):
    visible = incidents_visible_to(request.user)
    stats = {
        "total": visible.count(),
        "open": visible.exclude(status=Incident.Status.RESOLVED).count(),
        "critical": visible.filter(severity=Incident.Severity.CRITICAL)
        .exclude(status=Incident.Status.RESOLVED)
        .count(),
        "resolved": visible.filter(status=Incident.Status.RESOLVED).count(),
    }
    recent = visible.select_related("reporter")[:5]
    return render(request, "dashboard/home.html", {"stats": stats, "recent": recent})
