"""Seed a local PersonalID for the identity vault's local harness.

It makes a tenant and an Application on a new vault, through the provisioning functions in `identity.services`,
and a demo-number member the scripted phone signs in as. It turns the `identity_services` switch on,
sends the vault its `create_vault` command at once, and waits for the vault to publish its transport key, which
activates the vault and turns the Application on.

Running it again creates nothing new and changes no existing user; it turns the switch back on. It takes over no
account: a user already holding the admin's or the demo member's username is used only if it is the superuser, or a
`+7426` demo number, that the seed would have made.

Local only: it refuses unless DEBUG is on, IDENTITY_VAULT_ENVIRONMENT is `local` and IDENTITY_SQS_ENDPOINT_URL names a
local SQS, so it can only reach a local vault.
"""

import time

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from waffle.models import Switch

from flags.const import IDENTITY_SERVICES
from identity import inbox, outbox, services, sqs
from identity.local import DEMO_PASSWORD, DEMO_PHONE, DEMO_USERNAME
from identity.models import ApplicationMember, CommandState, VaultCommand, VaultState
from users.const import TEST_NUMBER_PREFIX

TENANT_REF = "local:org:1"
APPLICATION_REF = "local:opportunity:1"
ADMIN_USERNAME = "identity-local-admin"
ADMIN_PHONE = "+74260000000"
# How often the wait drains the outbox for the vault's key.
POLL_SECONDS = 2


class Command(BaseCommand):
    help = (
        "Local only: seed a tenant, an Application on a new vault and a demo-number member, then wait for the local "
        "vault to publish the vault's key, which turns the Application on."
    )

    def add_arguments(self, parser):
        parser.add_argument("--username", default=DEMO_USERNAME, help="The demo member's username.")
        parser.add_argument("--password", default=DEMO_PASSWORD, help="The demo member's password.")
        parser.add_argument("--phone", default=DEMO_PHONE, help="The demo member's phone number, a +7426 demo number.")
        parser.add_argument(
            "--wait", type=float, default=120, help="Seconds to wait for the vault's key; 0 doesn't wait."
        )

    def handle(self, *args, **options):
        _refuse_unless_local()
        admin = _local_admin()
        with transaction.atomic():
            tenant, _ = services.provision_tenant(external_ref=TENANT_REF, name="Local organisation", actor=admin)
            application, _ = services.provision_application(
                services.ApplicationRequest(tenant, APPLICATION_REF, "Local palm Application"), actor=admin
            )
            member, made = _demo_member(
                application, username=options["username"], password=options["password"], phone=options["phone"]
            )
            Switch.objects.update_or_create(name=IDENTITY_SERVICES, defaults={"active": True})
        vault = application.vault
        _send_pending_commands(vault)
        if options["wait"] and vault.state == VaultState.PENDING_KEYS:
            _wait_for_key(vault, options["wait"])
        application.refresh_from_db()
        password = f", password {options['password']}" if made else ""
        self.stdout.write(
            f"Tenant {tenant.tenant_id}; application {application.application_id}, {application.status}; vault "
            f"{vault.vault_id}, {vault.state}.\nDemo member {member.user.username}{password}, uaid {member.uaid}."
        )


def _refuse_unless_local():
    local = (settings.DEBUG, settings.IDENTITY_VAULT_ENVIRONMENT == "local", settings.IDENTITY_SQS_ENDPOINT_URL)
    if not all(local):
        raise CommandError(
            "seed_local_identity is local only: it needs DEBUG=True, IDENTITY_VAULT_ENVIRONMENT=local and "
            "IDENTITY_SQS_ENDPOINT_URL naming a local SQS."
        )


def _local_admin():
    """The superuser the seed's vault commands name as their issuer, made once. It can't sign in."""
    admin = get_user_model().objects.filter(username=ADMIN_USERNAME).first()
    if admin is None:
        admin = get_user_model().objects.create(
            username=ADMIN_USERNAME,
            phone_number=ADMIN_PHONE,
            name="Local identity admin",
            is_staff=True,
            is_superuser=True,
        )
        admin.set_unusable_password()
        admin.save(update_fields=["password"])
    elif not admin.is_superuser:
        raise CommandError(f"A user named {ADMIN_USERNAME} exists and isn't a superuser: the seed won't use it.")
    return admin


def _demo_member(application, *, username, password, phone):
    """The demo-number user, made with this password if there is none, as a member of the Application, and whether
    the user was made now. An existing user is used as it is, and only if it has a demo number."""
    user = get_user_model().objects.filter(username=username).first()
    made = user is None
    if made:
        user = get_user_model().objects.create(username=username, phone_number=phone, name="Identity demo")
        user.set_password(password)
        user.save(update_fields=["password"])
    elif not str(user.phone_number).startswith(TEST_NUMBER_PREFIX):
        raise CommandError(f"A user named {username} exists without a demo number: give --username for a new one.")
    member, _ = ApplicationMember.objects.get_or_create(application=application, user=user)
    return member, made


def _send_pending_commands(vault):
    """Send the vault's pending commands now, oldest first, rather than leave them to Celery. One that isn't taken
    stops the seed; those already sent stay sent, and running the seed again sends the rest."""
    if not sqs.inbox_configured():
        raise CommandError(
            "The vault's queues aren't set: set IDENTITY_VAULT_INBOX_URL and IDENTITY_VAULT_OUTBOX_URL."
        )
    for command in VaultCommand.objects.filter(vault=vault, state=CommandState.PENDING).order_by("pk"):
        try:
            inbox.send_command(command.pk)
        except inbox.InboxUnavailable:
            raise CommandError(
                f"The local vault's inbox didn't take {command.command} {command.command_id}: is its harness up? "
                "Commands already sent stay sent; running the seed again sends the rest."
            ) from None


def _wait_for_key(vault, seconds):
    """Drain the outbox until the vault is active, for at most `seconds`."""
    queue = sqs.outbox()
    if queue is None:
        raise CommandError("IDENTITY_VAULT_OUTBOX_URL isn't set, so the vault's key can't arrive.")
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        outbox.run_drain("outbox", queue)
        vault.refresh_from_db(fields=["state"])
        if vault.state == VaultState.ACTIVE:
            return
        time.sleep(min(POLL_SECONDS, max(deadline - time.monotonic(), 0)))
    raise CommandError(f"The vault hasn't published its key after {seconds:g} seconds: is the vault's worker running?")
