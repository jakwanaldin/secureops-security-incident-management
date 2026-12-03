from django.contrib import messages
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from audit.models import record

from .forms import AdminUserCreateForm, UserAccessForm
from .lockout import clear_failures, is_locked
from .models import User
from .permissions import admin_required


@admin_required
def user_list(request):
    users = User.objects.order_by("username")
    page = Paginator(users, 20).get_page(request.GET.get("page"))
    for u in page.object_list:
        u.locked = is_locked(u.username)
    return render(request, "accounts/user_list.html", {"page": page})


@admin_required
@require_http_methods(["POST"])
def user_unlock(request, pk):
    target = get_object_or_404(User, pk=pk)
    clear_failures(target.username)
    record(request.user, "ACCOUNT_UNLOCKED", target, f"{target.username} unlocked")
    messages.success(request, f"{target.username} unlocked.")
    return redirect("accounts:user_list")


@admin_required
@require_http_methods(["GET", "POST"])
def user_create(request):
    form = AdminUserCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        record(request.user, "USER_CREATED", user, f"{user.username} created with role {user.role}")
        messages.success(request, f"User {user.username} created.")
        return redirect("accounts:user_list")
    return render(request, "accounts/user_form.html", {"form": form, "heading": "Create user"})


@admin_required
@require_http_methods(["GET", "POST"])
def user_edit(request, pk):
    target = get_object_or_404(User, pk=pk)
    old_role, old_active = target.role, target.is_active
    form = UserAccessForm(request.POST or None, instance=target)

    if request.method == "POST" and form.is_valid():
        if target.pk == request.user.pk and (
            form.cleaned_data["role"] != User.Role.ADMIN or not form.cleaned_data["is_active"]
        ):
            form.add_error(None, "You cannot remove your own admin role or disable your own account.")
        else:
            target = form.save()
            if old_role != target.role:
                record(request.user, "USER_ROLE_CHANGED", target, f"{target.username}: {old_role} -> {target.role}")
            if old_active != target.is_active:
                state = "enabled" if target.is_active else "disabled"
                record(request.user, "USER_STATUS_CHANGED", target, f"{target.username} {state}")
            messages.success(request, f"{target.username} updated.")
            return redirect("accounts:user_list")

    return render(request, "accounts/user_form.html", {"form": form, "heading": f"Edit {target.username}", "target": target})
