from django.apps import AppConfig
from django.conf import settings
from django.core import checks


class IdentityConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "identity"

    def ready(self):
        checks.register(check_vault_environment)


def check_vault_environment(app_configs, **kwargs):
    """IDENTITY_VAULT_ENVIRONMENT names the vault account new vaults live in (Vault.environment)."""
    from identity.models import VaultEnvironment

    if settings.IDENTITY_VAULT_ENVIRONMENT in VaultEnvironment.values:
        return []
    return [
        checks.Error(
            f"IDENTITY_VAULT_ENVIRONMENT is {settings.IDENTITY_VAULT_ENVIRONMENT!r}, not one of "
            f"{', '.join(VaultEnvironment.values)}.",
            id="identity.E001",
        )
    ]
