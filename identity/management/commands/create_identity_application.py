from django.contrib.admin.models import ADDITION
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from identity import services
from identity.management.admin import add_admin_argument, get_admin, log_entry
from identity.models import Vault


class Command(BaseCommand):
    help = (
        "Provision a tenant and an Application by hand, as Connect will through the server API. "
        "Without --vault the Application gets a new vault, which is asked for its keys; it turns on when they "
        "publish. Running it again with the same refs returns what it made."
    )

    def add_arguments(self, parser):
        add_admin_argument(parser)
        parser.add_argument("--tenant-ref", required=True, help="The tenant's external ref, e.g. connect:org:<pk>.")
        parser.add_argument("--tenant-name", required=True)
        parser.add_argument(
            "--external-ref", required=True, help="The Application's external ref, e.g. connect:opportunity:<uuid>."
        )
        parser.add_argument("--name", required=True, help="The Application's name.")
        parser.add_argument("--vault", help="An existing active vault of the tenant to share, by its vault_id.")

    @transaction.atomic
    def handle(self, *args, **options):
        admin = get_admin(options["admin"])
        vault = None
        if options["vault"]:
            vault = Vault.objects.filter(vault_id=options["vault"]).first()
            if vault is None:
                raise CommandError(f"No vault {options['vault']}.")
        tenant, _ = services.provision_tenant(
            external_ref=options["tenant_ref"], name=options["tenant_name"], actor=admin
        )
        request = services.ApplicationRequest(tenant, options["external_ref"], options["name"], vault)
        try:
            application, created = services.provision_application(request, actor=admin)
        except services.IdentityChangeRefused as refused:
            raise CommandError(f"Not provisioned: {refused.code}.") from None
        if created:
            log_entry(admin, application, ADDITION, "Provisioned by create_identity_application.")
        self.stdout.write(
            f"{'Created' if created else 'Already provisioned'}: tenant {tenant.tenant_id}, application "
            f"{application.application_id}, vault {application.vault.vault_id}, status {application.status}."
        )
