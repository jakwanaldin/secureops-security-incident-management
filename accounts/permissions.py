import logging
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied

from audit.models import record

security_log = logging.getLogger("secureops.security")


def role_required(*allowed_roles):
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapper(request, *args, **kwargs):
            if request.user.role not in allowed_roles:
                security_log.warning(
                    "Access denied: user=%s role=%s path=%s",
                    request.user.username,
                    request.user.role,
                    request.path,
                )
                record(request.user, "ACCESS_DENIED", None,
                       f"{request.user.get_role_display()} tried to open {request.path}")
                raise PermissionDenied
            return view_func(request, *args, **kwargs)

        return wrapper

    return decorator


def security_staff_required(view_func):
    from .models import User

    return role_required(User.Role.ANALYST, User.Role.ADMIN)(view_func)


def admin_required(view_func):
    from .models import User

    return role_required(User.Role.ADMIN)(view_func)
