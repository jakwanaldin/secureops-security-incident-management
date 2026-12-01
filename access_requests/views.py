import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from accounts.permissions import security_staff_required
from audit.models import record

from .forms import AccessRequestForm, ReviewForm
from .models import AccessRequest

security_log = logging.getLogger("secureops.security")


def requests_visible_to(user):
    if user.is_security_staff:
        return AccessRequest.objects.all()
    return AccessRequest.objects.filter(requester=user)


def get_request_for_user(user, pk):
    try:
        return requests_visible_to(user).select_related("requester", "reviewer").get(pk=pk)
    except AccessRequest.DoesNotExist:
        if AccessRequest.objects.filter(pk=pk).exists():
            security_log.warning("IDOR attempt blocked: user=%s tried access_request=%s", user.username, pk)
        raise Http404("Request not found")


@login_required
def request_list(request):
    qs = requests_visible_to(request.user).select_related("requester", "reviewer")
    status = request.GET.get("status", "")
    if status in AccessRequest.Status.values:
        qs = qs.filter(status=status)
    page = Paginator(qs, 15).get_page(request.GET.get("page"))
    return render(request, "access_requests/list.html", {
        "page": page,
        "status": status,
        "statuses": AccessRequest.Status.choices,
    })


@login_required
@require_http_methods(["GET", "POST"])
def request_create(request):
    form = AccessRequestForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        access_request = form.save(commit=False)
        access_request.requester = request.user
        access_request.save()
        record(request.user, "ACCESS_REQUEST_SUBMITTED", access_request,
               f"{access_request.reference} {access_request.access_level} on {access_request.resource[:80]}")
        messages.success(request, f"Request {access_request.reference} submitted.")
        return redirect("access_requests:detail", pk=access_request.pk)
    return render(request, "access_requests/form.html", {"form": form})


@login_required
def request_detail(request, pk):
    access_request = get_request_for_user(request.user, pk)
    can_review = can_user_review(request.user, access_request)
    return render(request, "access_requests/detail.html", {
        "req": access_request,
        "can_review": can_review,
        "review_form": ReviewForm() if can_review else None,
        "is_own_request": access_request.requester_id == request.user.pk,
    })


@security_staff_required
@require_http_methods(["POST"])
def request_review(request, pk):
    with transaction.atomic():
        access_request = get_request_for_user(request.user, pk)
        if access_request.requester_id == request.user.pk:
            security_log.warning("Self-approval blocked: user=%s request=%s", request.user.username, pk)
            raise PermissionDenied("You cannot review your own request.")
        if not access_request.is_pending:
            messages.error(request, "This request has already been decided.")
            return redirect("access_requests:detail", pk=pk)

        form = ReviewForm(request.POST)
        if not form.is_valid():
            return render(request, "access_requests/detail.html", {
                "req": access_request, "can_review": True, "review_form": form, "is_own_request": False,
            })

        access_request.status = form.cleaned_data["decision"]
        access_request.review_comment = form.cleaned_data["comment"].strip()
        access_request.reviewer = request.user
        access_request.reviewed_at = timezone.now()
        access_request.save()

    action = "ACCESS_REQUEST_APPROVED" if access_request.status == AccessRequest.Status.APPROVED else "ACCESS_REQUEST_REJECTED"
    record(request.user, action, access_request, f"{access_request.reference} for {access_request.requester.username}")
    messages.success(request, f"{access_request.reference} {access_request.get_status_display().lower()}.")
    return redirect("access_requests:detail", pk=pk)


def can_user_review(user, access_request):
    return (
        user.is_security_staff
        and access_request.is_pending
        and access_request.requester_id != user.pk
    )
