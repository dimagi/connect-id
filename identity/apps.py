import re

from django.apps import AppConfig
from django.conf import settings
from django.core import checks


class IdentityConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "identity"

    def ready(self):
        checks.register(check_vault_environment)
        checks.register(check_capture_app)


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


SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def check_capture_app(app_configs, **kwargs):
    """IDENTITY_CAPTURE_APP, once set, is every config's `capture_app`, so it must have the config
    schema's shape, or every config would fail the phones' check."""
    value = settings.IDENTITY_CAPTURE_APP
    if value is None or _is_capture_app(value):
        return []
    return [
        checks.Error(
            "IDENTITY_CAPTURE_APP must be a JSON object with a package, cert_sha256 (a list of one or more SHA-256 "
            "digests in lowercase hex) and min_version_code (an integer of at least 1).",
            id="identity.E002",
        )
    ]


def _is_capture_app(value):
    if not isinstance(value, dict):
        return False
    package, digests, version = value.get("package"), value.get("cert_sha256"), value.get("min_version_code")
    return (
        isinstance(package, str)
        and package != ""
        and isinstance(digests, list)
        and digests != []
        and all(isinstance(digest, str) and SHA256_HEX.fullmatch(digest) for digest in digests)
        and type(version) is int
        and version >= 1
    )
