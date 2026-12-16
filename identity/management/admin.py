"""What the identity management commands share: the PersonalID superuser running one, who issues its commands to
the vault and is named in the admin history and the security log.
"""

from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.core.management.base import CommandError


def add_admin_argument(parser):
    parser.add_argument(
        "--admin",
        required=True,
        help="Username of the PersonalID superuser running this, who issues its commands to the vault.",
    )


def get_admin(username):
    admin = get_user_model().objects.filter(username=username, is_active=True, is_superuser=True).first()
    if admin is None:
        raise CommandError(f"{username!r} isn't an active PersonalID superuser.")
    return admin


def log_entry(admin, obj, action_flag, message):
    """Write the admin history entry an admin action would."""
    LogEntry.objects.log_actions(admin.pk, [obj], action_flag, message)
