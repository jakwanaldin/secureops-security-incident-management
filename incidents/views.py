from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.mail import send_mail
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_http_methods

from accounts.permissions import security_staff_required
from audit.models import AuditLog, record
from notifications.models import notify

from .access import get_incident_for_user, incidents_visible_to
from .forms import IncidentFilterForm, IncidentNoteForm, IncidentReportForm, IncidentTriageForm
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
        if data["unassigned"]:
            incidents = incidents.filter(assigned_to__isnull=True).exclude(status=Incident.Status.RESOLVED)

    query = request.GET.copy()
    query.pop("page", None)
    page = Paginator(incidents, 15).get_page(request.GET.get("page"))
    return render(request, "incidents/list.html", {
        "page": page, "filter_form": filter_form, "filter_query": query.urlencode(),
    })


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
    return render(request, "incidents/detail.html", detail_context(request.user, incident, IncidentNoteForm()))


@login_required
@require_http_methods(["POST"])
def incident_add_note(request, pk):
    incident = get_incident_for_user(request.user, pk)
    form = IncidentNoteForm(request.POST)
    if form.is_valid():
        note = form.save(commit=False)
        note.incident = incident
        note.author = request.user
        note.save()
        record(request.user, "INCIDENT_NOTE_ADDED", incident, f"Note added to {incident.reference}")
        messages.success(request, "Note added.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(request, "incidents/detail.html", detail_context(request.user, incident, form))


def detail_context(user, incident, note_form):
    timeline = [
        {"kind": "note", "when": n.created_at, "who": n.author.username, "text": n.body}
        for n in incident.notes.select_related("author")
    ]
    events = AuditLog.objects.filter(target_type="Incident", target_id=incident.pk).exclude(action="INCIDENT_NOTE_ADDED")
    timeline += [
        {"kind": "event", "when": e.timestamp, "who": e.actor_username, "text": e.description, "action": e.action}
        for e in events
    ]
    timeline.sort(key=lambda item: item["when"])
    steps = [value for value, _ in Incident.Status.choices]
    current = steps.index(incident.status)
    progress = [
        {"label": label, "state": "done" if i < current else "current" if i == current else "todo", "number": i + 1}
        for i, (_, label) in enumerate(Incident.Status.choices)
    ]
    return {
        "incident": incident,
        "can_edit": can_reporter_edit(user, incident),
        "can_delete": can_delete(user, incident),
        "timeline": timeline,
        "progress": progress,
        "note_form": note_form,
    }


@login_required
@require_http_methods(["GET", "POST"])
def incident_edit(request, pk):
    incident = get_incident_for_user(request.user, pk)
    if not can_reporter_edit(request.user, incident):
        record(request.user, "ACCESS_DENIED", incident, f"Tried to edit {incident.reference}")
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
    before = {f: getattr(incident, f) for f in ("status", "severity", "category", "assigned_to")}

    form = IncidentTriageForm(request.POST or None, instance=incident)
    if request.method == "POST" and form.is_valid():
        incident = form.save()
        for field, old in before.items():
            new = getattr(incident, field)
            if old != new:
                old_text = getattr(old, "username", old) or "Unassigned"
                new_text = getattr(new, "username", new) or "Unassigned"
                record(request.user, f"INCIDENT_{field.upper()}_CHANGED", incident, f"{field}: {old_text} -> {new_text}")
        notify_triage_changes(request.user, incident, before)
        messages.success(request, f"{incident.reference} updated.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(request, "incidents/triage.html", {"form": form, "incident": incident})


@login_required
@require_http_methods(["GET", "POST"])
def incident_delete(request, pk):
    incident = get_incident_for_user(request.user, pk)
    if not can_delete(request.user, incident):
        record(request.user, "ACCESS_DENIED", incident, f"Tried to delete {incident.reference}")
        raise PermissionDenied

    if request.method == "POST":
        reference = incident.reference
        record(request.user, "INCIDENT_DELETED", incident, f"{reference} '{incident.title[:100]}' deleted")
        incident.delete()
        messages.success(request, f"{reference} deleted.")
        return redirect("incidents:list")
    return render(request, "incidents/confirm_delete.html", {"incident": incident})


def notify_triage_changes(actor, incident, before):
    link = reverse("incidents:detail", args=[incident.pk])
    assignee = incident.assigned_to
    if assignee and assignee != before["assigned_to"] and assignee != actor:
        notify([assignee], f"{actor.username} assigned {incident.reference} '{incident.title[:80]}' to you.", link)

    resolved_now = incident.status == Incident.Status.RESOLVED and before["status"] != Incident.Status.RESOLVED
    if resolved_now and incident.reporter != actor:
        reporter = incident.reporter
        message = f"Your incident {incident.reference} has been resolved."
        if reporter.email:
            message += " You will receive a formal email with the outcome shortly."
            send_resolution_email(incident)
        notify([reporter], message, link)


def send_resolution_email(incident):
    reporter = incident.reporter
    body = (
        f"Dear {reporter.get_full_name() or reporter.username},\n\n"
        f"The security incident you reported has been resolved.\n\n"
        f"Reference: {incident.reference}\n"
        f"Title: {incident.title}\n"
        f"Resolution: {incident.resolution_notes}\n\n"
        f"If you notice anything else related to this incident, please report it in SecureOps.\n\n"
        f"Kind regards,\nSecurity Operations Team"
    )
    send_mail(f"[SecureOps] {incident.reference} resolved", body, None, [reporter.email], fail_silently=True)


def can_reporter_edit(user, incident):
    return incident.reporter_id == user.pk and incident.can_be_edited_by_reporter()


def can_delete(user, incident):
    if user.is_app_admin:
        return True
    return incident.reporter_id == user.pk and incident.status == Incident.Status.NEW
