import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from accounts.models import User
from accounts.permissions import security_staff_required
from audit.models import record
from notifications.models import notify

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
        other = AccessRequest.objects.filter(pk=pk).first()
        if other:
            security_log.warning("IDOR attempt blocked: user=%s tried access_request=%s", user.username, pk)
            record(user, "IDOR_BLOCKED", other,
                   f"Tried to open {other.reference} requested by {other.requester.username}")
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
        reviewers = User.objects.filter(role=User.Role.ADMIN, is_active=True)
        if access_request.access_level != AccessRequest.AccessLevel.ADMIN:
            reviewers = User.objects.filter(role__in=[User.Role.ADMIN, User.Role.ANALYST], is_active=True)
        notify(reviewers.exclude(pk=request.user.pk),
               f"New access request {access_request.reference} from {request.user.username}: "
               f"{access_request.get_access_level_display()} on {access_request.resource[:80]}",
               reverse("access_requests:detail", args=[access_request.pk]))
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
    access_request = get_request_for_user(request.user, pk)
    if access_request.requester_id == request.user.pk:
        security_log.warning("Self-approval blocked: user=%s request=%s", request.user.username, pk)
        record(request.user, "SELF_APPROVAL_BLOCKED", access_request,
               f"Tried to review own request {access_request.reference}")
        raise PermissionDenied("You cannot review your own request.")
    if needs_admin(request.user, access_request):
        security_log.warning("Admin-level review blocked: user=%s request=%s", request.user.username, pk)
        record(request.user, "ACCESS_DENIED", access_request,
               f"Analyst tried to review admin-level request {access_request.reference}")
        raise PermissionDenied("Only an administrator can approve administrator access.")

    with transaction.atomic():
        access_request = AccessRequest.objects.select_for_update().get(pk=pk)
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
    notify([access_request.requester],
           f"Your access request {access_request.reference} was {access_request.get_status_display().lower()} by {request.user.username}.",
           reverse("access_requests:detail", args=[pk]))
    messages.success(request, f"{access_request.reference} {access_request.get_status_display().lower()}.")
    return redirect("access_requests:detail", pk=pk)


def needs_admin(user, access_request):
    return access_request.access_level == AccessRequest.AccessLevel.ADMIN and not user.is_app_admin


def can_user_review(user, access_request):
    return (
        user.is_security_staff
        and access_request.is_pending
        and access_request.requester_id != user.pk
        and not needs_admin(user, access_request)
    )
