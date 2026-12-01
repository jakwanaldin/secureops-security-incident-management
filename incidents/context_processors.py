from .models import Incident


def unassigned_incidents(request):
    user = request.user
    if not user.is_authenticated or not user.is_security_staff:
        return {}
    count = Incident.objects.filter(assigned_to__isnull=True).exclude(status=Incident.Status.RESOLVED).count()
    return {"unassigned_count": count}
