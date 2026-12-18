from django.contrib.admin.models import CHANGE
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from identity import services
from identity.management.admin import FullOptionNames, add_admin_argument, get_admin, log_entry
from identity.models import NOTE_LENGTH, TransportKey

REFUSALS = {
    "REASON_INVALID": "--reason is a short lowercase code, such as compromise.",
    "NOTE_TOO_LONG": f"--note is at most {NOTE_LENGTH} characters.",
}


class Command(FullOptionNames, BaseCommand):
    help = (
        "Rotate a vault's transport key after a compromise: retire it, and the vault publishes the next. Until "
        "then its Applications show no key, so callouts are unavailable; the vault refuses envelopes under the "
        "retired key received from now."
    )

    def add_arguments(self, parser):
        parser.add_argument("kid", help="The key to retire, e.g. vlt_...:t1.")
        add_admin_argument(parser)
        parser.add_argument("--reason", required=True, help="A short code, such as compromise. It is logged.")
        parser.add_argument("--note", default="", help="Optional free text, kept with the command and never logged.")

    # The rotation and its admin history commit together, or neither does.
    @transaction.atomic
    def handle(self, *args, **options):
        change = services.AdminChange(get_admin(options["admin"]), options["reason"], options["note"])
        key = _transport_key(options["kid"])
        try:
            command = services.rotate_transport_key(key, change)
        except services.IdentityChangeRefused as refused:
            raise CommandError(REFUSALS.get(refused.code, f"Not rotated: {refused.code}.")) from None
        log_entry(
            change.actor, key, CHANGE, f"Retired ({change.reason}); queued rotate_transport_key {command.command_id}."
        )
        self.stdout.write(
            f"Retired {key.kid} and queued rotate_transport_key {command.command_id}. Its Applications show no key "
            "until the vault publishes the next one."
        )


def _transport_key(kid):
    key = TransportKey.objects.select_related("vault").filter(kid=kid).first()
    if key is None:
        raise CommandError(f"No transport key {kid}.")
    return key
