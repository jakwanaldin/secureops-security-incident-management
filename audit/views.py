from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import render

from accounts.permissions import admin_required

from .forms import AuditSearchForm
from .models import AuditLog


@admin_required
def audit_list(request):
    entries = AuditLog.objects.all()
    form = AuditSearchForm(request.GET or None)
    q = ""
    if form.is_valid():
        q = form.cleaned_data["q"].strip()
        if q:
            entries = entries.filter(
                Q(actor_username__icontains=q) | Q(action__icontains=q) | Q(description__icontains=q)
            )
    page = Paginator(entries, 25).get_page(request.GET.get("page"))
    return render(request, "audit/list.html", {"page": page, "form": form, "q": q})
