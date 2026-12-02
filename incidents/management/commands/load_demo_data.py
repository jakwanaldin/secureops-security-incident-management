from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from access_requests.models import AccessRequest
from accounts.models import User
from audit.models import record
from incidents.models import Incident, IncidentNote

INCIDENTS = [
    ("Ransomware note on finance laptop", "Files renamed with a .locked extension and a ransom note on the desktop.",
     "MALWARE", "CRITICAL", "IN_PROGRESS", "employee1", True),
    ("Phishing email impersonating IT helpdesk", "Email asked me to reset my password through an external link.",
     "PHISHING", "MEDIUM", "UNDER_REVIEW", "employee1", True),
    ("Lost company phone on train", "Phone left on the 8:15 train. It has Outlook installed.",
     "LOST_DEVICE", "HIGH", "NEW", "employee2", False),
    ("Unknown login from another country", "Got an MFA prompt I did not start at 3am.",
     "SUSPICIOUS_ACCOUNT", "HIGH", "NEW", "employee2", False),
    ("Shared drive link sent to external address", "Customer list was shared publicly by mistake.",
     "DATA_EXPOSURE", "CRITICAL", "NEW", "employee1", False),
    ("USB stick found in car park", "I did not plug it in. Handed it to reception.",
     "OTHER", "LOW", "RESOLVED", "employee2", True),
]


class Command(BaseCommand):
    help = "Load sample incidents and access requests for demonstrations."

    def handle(self, *args, **options):
        try:
            users = {u.username: u for u in User.objects.filter(
                username__in=["employee1", "employee2", "analyst1", "admin1"])}
            analyst = users["analyst1"]
            employee1, employee2 = users["employee1"], users["employee2"]
            admin = users["admin1"]
        except KeyError:
            raise CommandError("Run 'python manage.py create_demo_users' first.")

        if Incident.objects.exists():
            self.stdout.write("Incidents already exist, nothing loaded.")
            return

        for title, description, category, severity, status, reporter, assigned in INCIDENTS:
            incident = Incident.objects.create(
                title=title, description=description, category=category, severity=severity,
                status=status, reporter=users[reporter], assigned_to=analyst if assigned else None,
                resolution_notes="Device checked and destroyed safely." if status == "RESOLVED" else "",
            )
            record(users[reporter], "INCIDENT_CREATED", incident, f"{incident.reference} reported")
            if assigned:
                record(analyst, "INCIDENT_ASSIGNED_TO_CHANGED", incident, f"assigned_to: Unassigned -> {analyst.username}")

        ransomware = Incident.objects.get(title__startswith="Ransomware")
        IncidentNote.objects.create(incident=ransomware, author=analyst,
                                    body="Isolated the laptop from the network. Collecting the ransom note for analysis.")
        IncidentNote.objects.create(incident=ransomware, author=employee1,
                                    body="I opened an invoice attachment about an hour before this happened.")
        record(analyst, "INCIDENT_STATUS_CHANGED", ransomware, "status: NEW -> IN_PROGRESS")

        AccessRequest.objects.create(resource="Finance shared drive", access_level="READ",
                                     reason="Need the Q3 reports for the internal audit.", requester=employee1)
        AccessRequest.objects.create(resource="Firewall admin console", access_level="ADMIN",
                                     reason="Investigating blocked outbound traffic.", requester=analyst)
        approved = AccessRequest.objects.create(
            resource="HR system", access_level="WRITE", reason="I joined the HR team this week.",
            requester=employee2, status="APPROVED", reviewer=admin,
            review_comment="Confirmed with the HR manager.", reviewed_at=timezone.now(),
        )
        record(admin, "ACCESS_REQUEST_APPROVED", approved, f"{approved.reference} for {employee2.username}")
        self.stdout.write(self.style.SUCCESS("Demo incidents and access requests loaded."))
