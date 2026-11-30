from django.core.paginator import Paginator
from django.shortcuts import render

from accounts.permissions import admin_required

from .models import AuditLog


@admin_required
def audit_list(request):
    page = Paginator(AuditLog.objects.all(), 25).get_page(request.GET.get("page"))
    return render(request, "audit/list.html", {"page": page})
