"""The changes PersonalID makes to identity data. Admin and management commands call these, so each change is made,
checked and logged one way.

Every check a change needs is made here, and a refusal is always `IdentityChangeRefused`, with a code; callers may
show it in friendlier words. A change made by a PersonalID admin (`actor`) is logged to `connectid.security` as
`identity_admin_action`, with the action, the IDs it touched and its reason code, once its transaction commits, so
the log holds only changes that persisted. Free text, such as a command's note, stays in PersonalID and never
reaches the log. Callers in admin also write Django's `LogEntry`.

See docs/identity/vault-channel.md.
"""

import hashlib
import logging
import re
import uuid
from functools import partial
from typing import NamedTuple

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone
from identity_protocols.errors import IdError, ProtocolError
from identity_protocols.ids import parse_id
from identity_protocols.schemas import is_valid, schema

from identity import inbox, tasks
from identity.models import (
    NOTE_LENGTH,
    REASON_CODE_LENGTH,
    ActionType,
    Application,
    ApplicationStatus,
    IdentityAction,
    Tenant,
    TransportKey,
    Vault,
    VaultCommand,
    VaultState,
)
from identity.timestamps import format_timestamp
from users.models import ConnectUser
from utils.security_log import IDENTITY_ADMIN_ACTION, log_security_event

# A reason an admin gives, such as incident or removal_runbook. It is logged, so it is a code, never free text.
REASON_CODE = rf"[a-z][a-z0-9_.-]{{0,{REASON_CODE_LENGTH - 1}}}"
# The reasons a delete may give, from identity-protocols' common schema. An admin's delete gives one too.
DELETE_REASONS = tuple(schema("common")["$defs"]["delete_reason"]["enum"])
# The statuses an admin may set. An Application leaves `provisioning` only when its keys publish.
ADMIN_STATUSES = (ApplicationStatus.ON, ApplicationStatus.DRAINING, ApplicationStatus.OFF)


class IdentityChangeRefused(Exception):
    """A change PersonalID won't make. `code` says why. `detail`, when there is one, says where: the step of
    identity-protocols' `parse_id` that refused an ID, or the position of a modality that doesn't match the schema."""

    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail


class AdminChange(NamedTuple):
    """Who made an admin change and why: the PersonalID admin, a reason code, which is logged, and a free-text note,
    which is kept with the change and never logged."""

    actor: ConnectUser
    reason: str
    note: str = ""


def check_reason_code(reason):
    if not isinstance(reason, str) or not re.fullmatch(REASON_CODE, reason):
        raise IdentityChangeRefused("REASON_INVALID")


def check_note(note):
    if len(note) > NOTE_LENGTH:
        raise IdentityChangeRefused("NOTE_TOO_LONG")


def check_modalities(modalities):
    """A list of capture values, each matching the config schema's modality."""
    if not isinstance(modalities, list):
        raise IdentityChangeRefused("MODALITIES_INVALID")
    for position, modality in enumerate(modalities, start=1):
        if not is_valid("config.v1", modality, definition="modality"):
            raise IdentityChangeRefused("MODALITIES_INVALID", detail=position)


def check_vault_key(application, vault_key):
    """Check a vault key for the Application as the ID loop does: its syntax, a scheme it allows, and its parse."""
    try:
        parse_id(vault_key, application.id_schemes)
    except IdError as error:
        raise IdentityChangeRefused(error.code, detail=error.step) from None


def issue_command(vault_command):
    """Record a command for the vault, and send it once the transaction commits.

    `vault_command` is an unsaved VaultCommand: its vault, command and args, exactly one issuer (`issued_by_user`,
    a PersonalID admin, or `issued_by_client`, an identity client), and optionally a reason code and a note kept
    here and never sent. Refused, before anything is stored, if the vault would refuse the command.
    """
    try:
        inbox.check(inbox.command_message(vault_command))
    except ProtocolError as error:
        raise IdentityChangeRefused(error.code) from None
    vault_command.save()
    tasks.send_on_commit(tasks.send_vault_command, vault_command.pk)
    return vault_command


def queue_flag_notice(rejection):
    """Give a flagged refusal its flag ID, and send its notice once the transaction commits.

    Refused, before the flag ID is given, if the vault would refuse the notice.
    """
    if not rejection.flagged:
        raise IdentityChangeRefused("NOT_FLAGGED")
    if rejection.flag_id is None:
        flag_id = uuid.uuid4()
        try:
            inbox.check(inbox.flag_message(rejection, flag_id))
        except ProtocolError as error:
            raise IdentityChangeRefused(error.code) from None
        rejection.flag_id = flag_id
        rejection.save(update_fields=["flag_id"])
    tasks.send_on_commit(tasks.send_flag_notice, rejection.pk)


def retry_create_vault(vault, *, actor):
    """Ask a vault still waiting for its keys to create them, again. Safe to repeat: the vault creates a vault's
    keys only once, and a repeat publishes the same key again."""
    if vault.state != VaultState.PENDING_KEYS:
        raise IdentityChangeRefused("VAULT_NOT_PENDING_KEYS")
    command = issue_command(
        VaultCommand(vault=vault, command="create_vault", args=_create_vault_args(vault), issued_by_user=actor)
    )
    _log("retry_create_vault", actor, vault_id=vault.vault_id, command_id=command.command_id)
    return command


def delete_entry(application, vault_key, change):
    """Delete a vault entry by its full vault key, from admin. The delete rate limit doesn't count it, and a vault
    operator can undo it within 72 hours.

    There is no case check for now: the check guards against a delete aimed at the wrong entry, not
    against an attacker, and an admin names the entry by its full key, after seeing its enrolment."""
    check_vault_key(application, vault_key)
    if change.reason not in DELETE_REASONS:
        raise IdentityChangeRefused("REASON_INVALID")
    check_note(change.note)
    command = issue_command(
        VaultCommand(
            vault=application.vault,
            command="delete_entry",
            args={
                "vault_id": application.vault.vault_id,
                "application_id": application.application_id,
                "vault_key": vault_key,
                "reason": change.reason,
            },
            issued_by_user=change.actor,
            reason=change.reason,
            note=change.note,
        )
    )
    _log(
        "delete_entry",
        change.actor,
        application_id=application.application_id,
        command_id=command.command_id,
        reason=change.reason,
    )
    return command


def enrolment_of(application, vault_key):
    """The ledger row of the enrolment that created this vault key in the Application's vault, if PersonalID has
    it. Looked up by the full key, never the slug."""
    return IdentityAction.objects.filter(
        vault_id=application.vault_id, vault_key=vault_key, type=ActionType.ENROLL
    ).first()


def set_application_status(application, status, *, reason, actor):
    """Set an Application on, draining or off. Phones see it at their next config sync."""
    check_reason_code(reason)
    if status not in ADMIN_STATUSES:
        raise IdentityChangeRefused("STATUS_NOT_SETTABLE")
    if application.status == ApplicationStatus.PROVISIONING:
        raise IdentityChangeRefused("APPLICATION_PROVISIONING")
    application.status = status
    application.status_changed_at = timezone.now()
    application.save(update_fields=["status", "status_changed_at"])
    _log("set_application_status", actor, application_id=application.application_id, status=status, reason=reason)


def set_capture_values(application, modalities, *, actor):
    """Set the Application's capture values, each checked against the config schema's modality."""
    check_modalities(modalities)
    application.modalities = modalities
    application.save(update_fields=["modalities"])
    _log("set_capture_values", actor, application_id=application.application_id)


def revoke_member(member, *, reason, actor):
    """Revoke a membership, as Connect does when it suspends a worker. Uploads are still accepted for 14 days."""
    check_reason_code(reason)
    if member.revoked_at is not None:
        raise IdentityChangeRefused("MEMBER_REVOKED")
    member.revoked_at = timezone.now()
    member.revoke_reason = reason
    member.save(update_fields=["revoked_at", "revoke_reason"])
    _log("revoke_member", actor, application_id=member.application.application_id, uaid=member.uaid, reason=reason)


def reinstate_member(member, *, reason, actor):
    """Reinstate a revoked membership, keeping its uaid."""
    check_reason_code(reason)
    if member.revoked_at is None:
        raise IdentityChangeRefused("MEMBER_ACTIVE")
    member.revoked_at = None
    member.revoke_reason = ""
    member.save(update_fields=["revoked_at", "revoke_reason"])
    _log("reinstate_member", actor, application_id=member.application.application_id, uaid=member.uaid, reason=reason)


def log_admin_action(action, actor, **ids):
    """Log an admin action that changes no row here, such as draining the outbox's dead-letter queue: at once,
    outside a transaction, or when the caller's commits."""
    _log(action, actor, **ids)


def _create_vault_args(vault):
    return {
        "vault_id": vault.vault_id,
        "applications": [
            {"application_id": application.application_id, "id_schemes": application.id_schemes}
            for application in vault.applications.order_by("pk")
        ],
    }


def _log(action, actor, **ids):
    """Log an admin's change once its transaction commits, so a change that rolled back isn't logged. Outside a
    transaction it is logged at once."""
    if actor is not None:
        transaction.on_commit(
            partial(log_security_event, IDENTITY_ADMIN_ACTION, logging.INFO, action=action, actor_id=actor.pk, **ids)
        )


# Provisioning and key rotation, for the management commands.


class ApplicationRequest(NamedTuple):
    """What provisioning an Application takes:
    - tenant: the tenant it belongs to;
    - external_ref: the creator's ref for it, such as connect:opportunity:<uuid>;
    - name;
    - vault: optionally, an existing vault of the tenant's to share.
    """

    tenant: Tenant
    external_ref: str
    name: str
    vault: Vault | None = None


@transaction.atomic
def provision_tenant(*, external_ref, name, client=None, actor=None):
    """The tenant for one Connect organisation: made once per creator and `external_ref`.
    Returns (tenant, created)."""
    _lock_provisioning("tenant", client, external_ref)
    tenant, created = Tenant.objects.get_or_create(
        created_by=client, external_ref=external_ref, defaults={"name": name}
    )
    if created:
        _log("provision_tenant", actor, tenant_id=tenant.tenant_id)
    return tenant, created


@transaction.atomic
def provision_application(request, *, client=None, actor=None):
    """The Application for one Connect opportunity, made once per creator and `external_ref`.
    Returns (application, created).

    Without a vault, it gets a new one, waiting for its keys, and the vault is told to create them; the
    Application turns on when they publish. With a vault, which must be the tenant's and active, the Application
    takes its key and is on at once, and the vault is told of it. A replay naming another tenant or vault is
    refused with CONFLICT.
    """
    _lock_provisioning("application", client, request.external_ref)
    existing = _provisioned_before(request, client)
    if existing is not None:
        return existing, False
    if request.vault is None:
        application = _on_a_new_vault(request, client=client, actor=actor)
    else:
        application = _on_a_shared_vault(request, client=client, actor=actor)
    _log(
        "provision_application",
        actor,
        application_id=application.application_id,
        vault_id=application.vault.vault_id,
    )
    return application, True


def _lock_provisioning(kind, client, external_ref):
    """Hold a transaction-scoped PostgreSQL advisory lock on what one creator provisions under one ref, so two
    concurrent calls run one after the other, and the second finds the first's row: it is returned, or refused with
    CONFLICT. A lock, rather than catching the unique constraint's IntegrityError, keeps a rejected INSERT's
    statement out of the database's log."""
    creator = client.pk if client is not None else "by-hand"
    digest = hashlib.sha256(f"identity.{kind}:{creator}:{external_ref}".encode()).digest()
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [int.from_bytes(digest[:8], "big", signed=True)])


def _provisioned_before(request, client):
    """The Application this creator already made for the ref, or None. CONFLICT if it isn't this request's."""
    existing = Application.objects.filter(created_by=client, external_ref=request.external_ref).first()
    if existing is None:
        return None
    same_tenant = existing.tenant_id == request.tenant.pk
    same_vault = request.vault is None or existing.vault_id == request.vault.pk
    if not (same_tenant and same_vault):
        raise IdentityChangeRefused("CONFLICT")
    return existing


def _on_a_new_vault(request, *, client, actor):
    vault = Vault.objects.create(tenant=request.tenant, environment=settings.IDENTITY_VAULT_ENVIRONMENT)
    application = Application.objects.create(
        vault=vault, name=request.name, external_ref=request.external_ref, created_by=client
    )
    issue_command(
        VaultCommand(
            vault=vault,
            command="create_vault",
            args=_create_vault_args(vault),
            issued_by_user=actor,
            issued_by_client=client,
        )
    )
    return application


def _on_a_shared_vault(request, *, client, actor):
    # Locked, so a removal committed meanwhile is seen, and none commits until this does.
    vault = Vault.objects.select_for_update().get(pk=request.vault.pk)
    if vault.tenant_id != request.tenant.pk or vault.state != VaultState.ACTIVE:
        raise IdentityChangeRefused("VAULT_UNAVAILABLE")
    application = Application.objects.create(
        vault=vault,
        name=request.name,
        external_ref=request.external_ref,
        created_by=client,
        status=ApplicationStatus.ON,
    )
    issue_command(
        VaultCommand(
            vault=vault,
            command="register_application",
            args={
                "vault_id": vault.vault_id,
                "application_id": application.application_id,
                "id_schemes": application.id_schemes,
            },
            issued_by_user=actor,
            issued_by_client=client,
        )
    )
    return application


@transaction.atomic
def rotate_transport_key(key, change):
    """Rotate a vault's transport key after a compromise: retire this key, and tell the vault, which publishes the
    next. Its Applications' config shows no key, so callouts are unavailable, until the next one is published.
    The vault refuses envelopes under the retired key received from `retired_at`, on PersonalID's clock."""
    check_reason_code(change.reason)
    check_note(change.note)
    # Locked and read afresh, so two rotations of one key can't both pass the check.
    key = TransportKey.objects.select_for_update(of=("self",)).select_related("vault").get(pk=key.pk)
    if key.retired_at is not None:
        raise IdentityChangeRefused("KEY_RETIRED")
    key.retired_at = timezone.now()
    key.retire_reason = change.reason
    key.save(update_fields=["retired_at", "retire_reason"])
    command = issue_command(
        VaultCommand(
            vault=key.vault,
            command="rotate_transport_key",
            args={"vault_id": key.vault.vault_id, "kid": key.kid, "retired_at": format_timestamp(key.retired_at)},
            issued_by_user=change.actor,
            reason=change.reason,
            note=change.note,
        )
    )
    _log("rotate_transport_key", change.actor, kid=key.kid, command_id=command.command_id, reason=change.reason)
    return command
