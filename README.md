# SecureOps

SecureOps is a Security Incident and Access Management Portal built with Django and SQLite for the Secure Web Development module. Staff report security incidents and request access to systems. Security analysts triage the incidents, and administrators manage users and review the audit log.

It runs locally only.

## Roles

| | Employee | Security Analyst | Administrator |
|---|---|---|---|
| Report incidents, see own incidents | Yes | Yes | Yes |
| See and triage all incidents | No | Yes | Yes |
| Delete incidents | Own, while New | Own, while New | Any |
| Submit access requests | Yes | Yes | Yes |
| Approve Read / Write access | No | Yes, not own | Yes, not own |
| Approve Administrator access | No | No | Yes, not own |
| Manage users and roles | No | No | Yes |
| Audit log | No | No | Yes |

## Features

- Incident reporting with category, severity, status, assignment, notes and a timeline
- Access requests with approve and reject, and a required comment on rejection
- Notifications when an incident is assigned to you, when your incident is resolved, and when a request needs review or is decided
- A resolution email to the reporter (printed to the console in development)
- Dashboard by role, an unassigned incident counter, and search and filters
- An audit log with search, covering changes and blocked access attempts

## Security controls

| Risk | Control | Where |
|---|---|---|
| Broken access control and IDOR | Every query goes through `incidents_visible_to` or `requests_visible_to`. Another user's record returns 404 and is logged as `IDOR_BLOCKED`. | `incidents/access.py`, `access_requests/views.py` |
| Privilege escalation | `role_required` decorators on views. Denials return 403 and are logged as `ACCESS_DENIED`. | `accounts/permissions.py` |
| Mass assignment | Forms list their allowed fields. The reporter, requester and reviewer are set on the server. | `*/forms.py` |
| Separation of duties | Nobody can approve their own access request. Analysts can't grant Administrator access. | `access_requests/views.py` |
| SQL injection | Django ORM only, with no raw SQL. Search input is length-limited and validated. | `incidents/views.py`, `audit/views.py` |
| XSS | Template auto-escaping, no `safe` filter, and a strict Content-Security-Policy with no inline scripts or styles | `config/middleware.py`, `config/settings.py` |
| CSRF | Django CSRF on every POST. Logout and state changes are POST only. | `config/settings.py` |
| Brute force | The account locks for 15 minutes after 5 failed logins. An admin can unlock it. | `accounts/lockout.py`, `accounts/signals.py` |
| Weak passwords | At least 12 characters, common and numeric passwords rejected, PBKDF2 hashing | `config/settings.py` |
| Session hijacking | HttpOnly and SameSite cookies, a 30-minute idle timeout, and Secure cookies plus HSTS when `DJANGO_USE_HTTPS=True` | `config/settings.py` |
| Clickjacking and sniffing | `X-Frame-Options: DENY`, `nosniff`, and a same-origin referrer policy | `config/settings.py` |
| Error leakage | `DEBUG=False` by default and custom 403 and 404 pages | `templates/403.html`, `templates/404.html` |
| Secrets | The secret key comes from `.env`, which is git-ignored. The app refuses to start without it. | `.env.example` |
| Logging | Security events go to `logs/security.log`, and changes go to the audit log | `accounts/signals.py`, `audit/models.py` |

## Setup

Requires Python 3.10 or newer.

```
git clone https://github.com/jakwanaldin/secureops-security-incident-management.git
cd secureops-security-incident-management
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

On macOS or Linux, use `source venv/bin/activate` and `cp .env.example .env`.

Put a long random value in `DJANGO_SECRET_KEY` in `.env`. You can generate one with:

```
python -c "import secrets; print(secrets.token_urlsafe(50))"
```

Then run:

```
python manage.py migrate
python manage.py create_demo_users
python manage.py load_demo_data
python manage.py runserver --insecure
```

`create_demo_users` creates employee1, employee2, analyst1 and admin1 with random passwords and prints them once. `--insecure` lets the development server serve CSS while `DEBUG=False`. Open http://127.0.0.1:8000.

## Tests

```
python manage.py test
```

There are 96 tests covering functional behaviour, access control (IDOR, role checks, self-approval), XSS and SQL injection input, CSRF, validation, notifications and login lockout.

## Static analysis

Bandit found no issues in the application code. The only findings are 8 low-severity test passwords. See [docs/bandit-report.html](docs/bandit-report.html).

## Project structure

```
accounts/          users, roles, login lockout, user management
incidents/         incident reporting, triage, notes, object-level access
access_requests/   access requests and review
notifications/     in-app notifications
audit/             audit log and search
dashboard/         role-based dashboard
config/            settings, URLs, security headers middleware
templates/         HTML templates
static/            CSS, JS and vendored Bootstrap
docs/              security scan results
```

## Limitations

- SQLite and the development server are for local use only.
- Email uses Django's console backend, so no real mail is sent.
- Approving an access request records the decision but doesn't change permissions in any real system.
- Lockout is per username. It slows down guessing, but a determined attacker could use it to lock someone out for 15 minutes.
