import secrets

from django.core.management.base import BaseCommand

from accounts.models import User

DEMO_USERS = [
    ("employee1", User.Role.EMPLOYEE),
    ("employee2", User.Role.EMPLOYEE),
    ("analyst1", User.Role.ANALYST),
    ("admin1", User.Role.ADMIN),
]


class Command(BaseCommand):
    help = "Create demo accounts (employee1, employee2, analyst1, admin1) with random passwords."

    def handle(self, *args, **options):
        for username, role in DEMO_USERS:
            if User.objects.filter(username=username).exists():
                self.stdout.write(f"{username} already exists, skipped")
                continue
            password = secrets.token_urlsafe(12)
            User.objects.create_user(username=username, password=password, role=role,
                                     email=f"{username}@secureops.local")
            self.stdout.write(f"{username:<10} role={role:<9} password={password}")
        self.stdout.write(self.style.WARNING("Save these passwords now. They are not shown again."))
