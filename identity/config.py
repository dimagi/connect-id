"""GET identity/applications/: the Application config a phone syncs. See docs/identity/mobile-api.md.

One config for each Application the caller may still use (`identity.members`) whose status isn't `provisioning`.
Until IDENTITY_CAPTURE_APP is set, there are none: every config names the identity app phones call out to, so no
config is served without one, and no phone starts a capture. Nothing in it says anything about an action.
"""

from django.conf import settings
from django.db.models import Prefetch

from identity import members
from identity.models import ApplicationMember, ApplicationStatus, TransportKey, VaultState

CONFIG_VER = 1
# The envelope's `alg` and `enc` together, not the key's own `RSA-OAEP-256`.
ENVELOPE_ALG = "RSA-OAEP-256+A256GCM"


def configs_for(user, now):
    capture_app = settings.IDENTITY_CAPTURE_APP
    if not capture_app:
        return []
    memberships = (
        ApplicationMember.objects.filter(members.usable_filter(now), user=user)
        .exclude(application__status=ApplicationStatus.PROVISIONING)
        .select_related("application__vault")
        .prefetch_related(
            "application__resources",
            # A vault has at most one unretired key, fetched with the rest rather than once per config.
            Prefetch(
                "application__vault__transportkeys",
                queryset=TransportKey.objects.filter(retired_at=None),
                to_attr="unretired_keys",
            ),
        )
        .order_by("pk")
    )
    return [_config(member, capture_app) for member in memberships]


def _config(member, capture_app):
    application = member.application
    vault = application.vault
    return {
        "config_ver": CONFIG_VER,
        "application_id": application.application_id,
        "environment": vault.environment,
        "status": "removed" if vault.state == VaultState.REMOVED else application.status,
        "vault": {"vault_id": vault.vault_id},
        "member": {"uaid": member.uaid, "role": member.role, "state": "revoked" if member.revoked_at else "active"},
        "id_schemes": application.id_schemes,
        "modalities": application.modalities,
        "encryption": _encryption(vault),
        "capture_app": capture_app,
        "resources": [_resource(resource) for resource in application.resources.all()],
    }


def _encryption(vault):
    """The vault's unretired transport key; None while a retired key awaits its replacement, so callouts are
    unavailable. `signature` is served as the vault published it."""
    if not vault.unretired_keys:
        return None
    [key] = vault.unretired_keys
    return {"kid": key.kid, "alg": ENVELOPE_ALG, "public_key": key.public_key, "signature": key.signature}


def _resource(resource):
    return {
        "id": resource.resource_id,
        "name": resource.name,
        "version": resource.version,
        "sha256": resource.bundle_sha256,
        "model_sha256": resource.model_sha256,
        "size": resource.size,
        "requires": resource.requires,
    }
