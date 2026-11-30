from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from accounts.permissions import security_staff_required
from audit.models import record

from .access import get_incident_for_user, incidents_visible_to
from .forms import IncidentFilterForm, IncidentReportForm, IncidentTriageForm
from .models import Incident


@login_required
def incident_list(request):
    incidents = incidents_visible_to(request.user).select_related("reporter", "assigned_to")

    filter_form = IncidentFilterForm(request.GET or None)
    if filter_form.is_valid():
        data = filter_form.cleaned_data
        if data["q"]:
            incidents = incidents.filter(Q(title__icontains=data["q"]) | Q(description__icontains=data["q"]))
        for field in ("status", "severity", "category"):
            if data[field]:
                incidents = incidents.filter(**{field: data[field]})

    page = Paginator(incidents, 15).get_page(request.GET.get("page"))
    return render(request, "incidents/list.html", {"page": page, "filter_form": filter_form})


@login_required
@require_http_methods(["GET", "POST"])
def incident_create(request):
    form = IncidentReportForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        incident = form.save(commit=False)
        incident.reporter = request.user
        incident.save()
        record(request.user, "INCIDENT_CREATED", incident, f"{incident.reference} reported")
        messages.success(request, f"Incident {incident.reference} reported.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(request, "incidents/form.html", {"form": form, "heading": "Report a security incident"})


@login_required
def incident_detail(request, pk):
    incident = get_incident_for_user(request.user, pk)
    return render(
        request,
        "incidents/detail.html",
        {
            "incident": incident,
            "can_edit": can_reporter_edit(request.user, incident),
            "can_delete": can_delete(request.user, incident),
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def incident_edit(request, pk):
    incident = get_incident_for_user(request.user, pk)
    if not can_reporter_edit(request.user, incident):
        raise PermissionDenied

    form = IncidentReportForm(request.POST or None, instance=incident)
    if request.method == "POST" and form.is_valid():
        form.save()
        record(request.user, "INCIDENT_EDITED", incident, f"Changed: {', '.join(form.changed_data) or 'nothing'}")
        messages.success(request, "Incident updated.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(request, "incidents/form.html", {"form": form, "heading": f"Edit {incident.reference}"})


@security_staff_required
@require_http_methods(["GET", "POST"])
def incident_triage(request, pk):
    incident = get_incident_for_user(request.user, pk)
    before = {f: getattr(incident, f) for f in ("status", "severity", "category", "assigned_to_id")}

    form = IncidentTriageForm(request.POST or None, instance=incident)
    if request.method == "POST" and form.is_valid():
        incident = form.save()
        for field, old in before.items():
            new = getattr(incident, field)
            if old != new:
                name = field.replace("_id", "")
                record(request.user, f"INCIDENT_{name.upper()}_CHANGED", incident, f"{name}: {old} -> {new}")
        messages.success(request, f"{incident.reference} updated.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(request, "incidents/triage.html", {"form": form, "incident": incident})


@login_required
@require_http_methods(["GET", "POST"])
def incident_delete(request, pk):
    incident = get_incident_for_user(request.user, pk)
    if not can_delete(request.user, incident):
        raise PermissionDenied

    if request.method == "POST":
        reference = incident.reference
        record(request.user, "INCIDENT_DELETED", incident, f"{reference} '{incident.title[:100]}' deleted")
        incident.delete()
        messages.success(request, f"{reference} deleted.")
        return redirect("incidents:list")
    return render(request, "incidents/confirm_delete.html", {"incident": incident})


def can_reporter_edit(user, incident):
    return incident.reporter_id == user.pk and incident.can_be_edited_by_reporter()


def can_delete(user, incident):
    if user.is_app_admin:
        return True
    return incident.reporter_id == user.pk and incident.status == Incident.Status.NEW
