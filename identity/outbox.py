"""What PersonalID does with each message from the vault's outbox. See docs/identity/vault-channel.md.

`run_drain` drains a queue (the outbox, or its dead-letter queue when an admin asks) under a lock, so two runs never
overlap, and logs how many messages it applied and how many it left. `drain` receives up to 10 messages at a time,
waiting at most 2 seconds, for at most 20 seconds. Each message is read with identity-protocols' `parse_message`:
its strict JSON parser, which refuses a NUL character, then its outbox schemas. Then it is applied in its own
transaction and deleted once that commits. Applying is idempotent by the ID the message carries (action_id,
command_id, kid, the undone ID or vault_id), so one delivered twice changes nothing the second time. Each applier
takes the message type `identity.outbox_messages` defines for it.

A message that isn't applied stays on the queue, logged as `identity_outbox_unapplied` with its IDs and never its
contents: one that fails its checks, a NUL character among them, one naming an action, command or vault PersonalID
doesn't know, one that conflicts with what PersonalID holds, or one whose apply raised. After 5 receives SQS moves it
to the dead-letter queue, whose depth alarms, so nothing is dropped silently.

When PersonalID can't work, the run ends and leaves its messages for the next one, without marking them unapplied:
on an SQS error, logged by its class and code only, since its text names the vault account; and on a lost database
connection, so an outage doesn't send the outbox to the dead-letter queue.

Withdrawal state follows the vault's order, not the order messages arrive in: every withdrawn and reinstated event is
recorded, and a vault key's state comes from all of them. The newest on the vault's clock decides, and a withdrawal
wins a tie.

A result is checked for under its ledger row's lock, never by catching the unique constraint: a failed
write's message would quote the result. The parser refuses a NUL character for the same reason: PostgreSQL can't
store one, and the failed statement would be logged in full.
"""

import logging
import time
import uuid
from collections import Counter
from typing import NamedTuple

import sentry_sdk
from django.core.cache import caches
from django.db import InterfaceError, OperationalError, transaction
from django.db.models import Max, Min
from django.utils import timezone
from identity_protocols import messages
from identity_protocols.errors import ProtocolError

from identity import sqs
from identity.models import (
    ActionResult,
    ActionState,
    ActionType,
    Application,
    ApplicationStatus,
    CommandState,
    IdentityAction,
    ResultStatus,
    TransportKey,
    Vault,
    VaultCommand,
    VaultState,
    WithdrawalEvent,
    WithdrawalKind,
    WithdrawalSource,
)
from identity.outbox_messages import (
    ActionResultMessage,
    CommandResultMessage,
    EntryReinstatedMessage,
    TransportKeyPublishedMessage,
    VaultRemovedMessage,
    VaultResult,
)
from identity.timestamps import parse_timestamp
from utils.security_log import IDENTITY_OUTBOX_UNAPPLIED, log_security_event

logger = logging.getLogger(__name__)

TIME_LIMIT_SECONDS = 20
# How long a run's lock outlives a process that dies holding it: past the run's limit and a last, retried receive.
LOCK_TIMEOUT_SECONDS = TIME_LIMIT_SECONDS + sqs.ATTEMPTS * sqs.RECEIVE_READ_TIMEOUT_SECONDS + 10
RESULT_CONFLICT = "RESULT_CONFLICT"
TYPE_UNSUPPORTED = "TYPE_UNSUPPORTED"
# The IDs an unapplied message is logged with, when it has them.
LOGGED_IDS = ("type", "action_id", "command_id", "vault_id", "kid")
# A lost database connection: the run ends, and its messages wait for the next one.
DATABASE_UNAVAILABLE = (OperationalError, InterfaceError)


class Unapplied(Exception):
    """A message PersonalID can't apply. Its `reason` is a code, logged with the message's IDs."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Drained(NamedTuple):
    applied: int
    unapplied: int


def run_drain(name, queue):
    """One run of a drain, unless another run of it holds its lock. Logs what it did. `name` names the queue in the
    log, such as "outbox"."""
    lock = f"identity_drain:{name.replace(' ', '_')}"
    if not caches["locks"].add(lock, 1, timeout=LOCK_TIMEOUT_SECONDS):
        logger.info("identity %s drain: skipped, another run is draining it", name)
        return None
    try:
        drained = drain(queue)
    finally:
        caches["locks"].delete(lock)
    logger.info("identity %s drain: applied=%d left=%d", name, drained.applied, drained.unapplied)
    return drained


def drain(queue, *, time_limit=TIME_LIMIT_SECONDS):
    """Apply what the queue holds, deleting each message applied, until it is empty, the time is up, or PersonalID
    can't work."""
    tally = Counter()
    try:
        _drain_batches(queue, tally, stop_at=time.monotonic() + time_limit)
    except sqs.ERRORS as error:
        log = logger.error if sqs.is_permanent(error) else logger.warning
        log("identity outbox drain stopped: %s; its messages wait for the next run", sqs.describe(error))
    except DATABASE_UNAVAILABLE as error:
        logger.warning(
            "identity outbox drain stopped: error=%s; the database is unavailable, and its messages wait for the "
            "next run",
            type(error).__name__,
        )
    return Drained(tally["applied"], tally["unapplied"])


def _drain_batches(queue, tally, *, stop_at):
    while (remaining := stop_at - time.monotonic()) > 0:
        batch = queue.receive(wait_seconds=min(sqs.LONG_POLL_SECONDS, int(remaining)))
        if not batch:
            return
        _apply_batch(queue, batch, tally)


def _apply_batch(queue, batch, tally):
    """Apply each message received, deleting those applied."""
    for message in batch:
        if apply_body(message["Body"], message_id=message["MessageId"]):
            queue.delete(message)
            tally["applied"] += 1
        else:
            tally["unapplied"] += 1


def apply_body(body, *, message_id):
    """Parse, check and apply one message. True if it is applied, or was already, so it can be deleted. A lost
    database connection is raised, to end the run.

    A body that `parse_message` refuses is logged by its message ID only: nothing in it has passed the checks."""
    try:
        message = messages.parse_message("outbox", body)
    except ProtocolError as error:
        return _unapplied(error.code, message_id, None)
    try:
        if message["type"] not in APPLIERS:
            raise Unapplied(TYPE_UNSUPPORTED)
        with transaction.atomic():
            APPLIERS[message["type"]](message)
    except Unapplied as error:
        return _unapplied(error.reason, message_id, message)
    except DATABASE_UNAVAILABLE:
        raise
    except Exception as error:
        # A bug, or the database refusing a write. Sentry gets it through the identity hook, which drops frame
        # variables and database messages; the log gets the error's class.
        sentry_sdk.capture_exception(error)
        return _unapplied(type(error).__name__, message_id, message)
    return True


def _unapplied(reason, message_id, message):
    ids = {name: message.get(name) for name in LOGGED_IDS} if isinstance(message, dict) else {}
    log_security_event(IDENTITY_OUTBOX_UNAPPLIED, reason=reason, message_id=message_id, **ids)
    return False


def apply_action_result(message: ActionResultMessage) -> None:
    """Store the vault's result and move its ledger row on. A different second result for the same action
    keeps the first and flags the row RESULT_CONFLICT."""
    action = _locked_action(message)
    result = message["result"]
    existing = ActionResult.objects.filter(action=action).first()
    if existing is not None:
        _keep_first(action, existing, result)
        return
    _record_result(action, result)


def _locked_action(message: ActionResultMessage) -> IdentityAction:
    """The result's ledger row, locked, or Unapplied if PersonalID doesn't have it or the result names another
    type or vault key. Only the ledger row is locked, not its Application."""
    action = (
        IdentityAction.objects.select_for_update(of=("self",))
        .select_related("application")
        .filter(action_id=message["action_id"])
        .first()
    )
    if action is None:
        raise Unapplied("ACTION_UNKNOWN")
    result = message["result"]
    # The vault echoes the action's type and vault key, or null when it couldn't read them.
    if any(result[name] not in (None, getattr(action, name)) for name in ("type", "vault_key")):
        raise Unapplied("RESULT_MISMATCH")
    return action


def _keep_first(action: IdentityAction, existing: ActionResult, result: VaultResult) -> None:
    """A repeat of the stored result changes nothing; a different one is flagged, and the first kept."""
    if existing.result != result and RESULT_CONFLICT not in action.flags:
        action.flags = [*action.flags, RESULT_CONFLICT]
        action.save(update_fields=["flags", "updated_at"])


def _record_result(action: IdentityAction, result: VaultResult) -> None:
    """Store the result as received and move the ledger row. A device delete's `ok` withdraws its vault key."""
    processed_at = parse_timestamp(result["processed_at"])
    ActionResult.objects.create(
        action=action,
        ver=result["ver"],
        status=result["status"],
        code=result["code"],
        processed_at=processed_at,
        result=result,
    )
    ok = result["status"] == ResultStatus.OK
    action.state = ActionState.PROCESSED if ok else ActionState.REJECTED
    action.result_status = result["status"]
    action.result_code = result["code"]
    # PersonalID's clock, on purpose: when the result was applied here. ActionResult.processed_at keeps the vault's.
    action.processed_at = timezone.now()
    action.save(update_fields=["state", "result_status", "result_code", "processed_at", "updated_at"])
    if ok and action.type == ActionType.DELETE:
        _record_withdrawal(_device_delete(action).event(WithdrawalKind.WITHDRAWN, occurred_at=processed_at))


def apply_command_result(message: CommandResultMessage) -> None:
    """Record the vault's answer to a command. An admin delete's `ok` withdraws its vault key. A second answer that
    differs from the first is unapplied (COMMAND_RESULT_CONFLICT)."""
    command = _locked_command(message)
    answer = {name: message[name] for name in ("status", "code", "processed_at", "result")}
    if command.state in (CommandState.ACKNOWLEDGED, CommandState.FAILED):
        if command.result != answer:
            raise Unapplied("COMMAND_RESULT_CONFLICT")
        return
    ok = message["status"] == ResultStatus.OK
    command.state = CommandState.ACKNOWLEDGED if ok else CommandState.FAILED
    command.acknowledged_at = timezone.now()
    command.result = answer
    command.save(update_fields=["state", "acknowledged_at", "result"])
    if ok and command.command == "delete_entry":
        occurred_at = parse_timestamp(message["processed_at"])
        _record_withdrawal(_admin_delete(command).event(WithdrawalKind.WITHDRAWN, occurred_at=occurred_at))


def _locked_command(message: CommandResultMessage) -> VaultCommand:
    """The answer's command, locked, or Unapplied if PersonalID didn't send it."""
    command = VaultCommand.objects.select_for_update().filter(command_id=message["command_id"]).first()
    if command is None:
        raise Unapplied("COMMAND_UNKNOWN")
    if command.command != message["command"]:
        raise Unapplied("COMMAND_MISMATCH")
    return command


def apply_transport_key_published(message: TransportKeyPublishedMessage) -> None:
    """Store the vault's new transport key. A vault's first key activates it, and turns on its provisioning
    Applications. A known kid with another public key is unapplied (KEY_CONFLICT)."""
    vault = _locked_vault(message["vault_id"])
    known = TransportKey.objects.filter(kid=message["kid"]).first()
    if known is not None:
        if known.public_key != message["public_key"]:
            raise Unapplied("KEY_CONFLICT")
        return
    _check_new_key(vault, message)
    TransportKey.objects.create(
        vault=vault,
        kid=message["kid"],
        alg=message["alg"],
        public_key=message["public_key"],
        published_at=parse_timestamp(message["published_at"]),
    )
    if vault.state == VaultState.PENDING_KEYS:
        _activate(vault)


def _check_new_key(vault: Vault, message: TransportKeyPublishedMessage) -> None:
    """Unapplied if the vault can't take this key now."""
    if vault.state == VaultState.REMOVED:
        raise Unapplied("VAULT_REMOVED")
    # Reserved. Its shape comes with signed keys, so until then one isn't accepted.
    if message["signature"] is not None:
        raise Unapplied("SIGNATURE_UNSUPPORTED")
    if TransportKey.objects.filter(vault=vault, retired_at=None).exists():
        raise Unapplied("UNRETIRED_KEY_EXISTS")


def _activate(vault):
    """A vault's first key: the vault is active, and its provisioning Applications are on."""
    now = timezone.now()
    vault.state = VaultState.ACTIVE
    vault.activated_at = now
    vault.save(update_fields=["state", "activated_at"])
    Application.objects.filter(vault=vault, status=ApplicationStatus.PROVISIONING).update(
        status=ApplicationStatus.ON, status_changed_at=now
    )


def apply_entry_reinstated(message: EntryReinstatedMessage) -> None:
    """An operator undid a delete within its 72 hours: record it, and set the vault key's withdrawal from all its
    events."""
    vault = _locked_vault(message["vault_id"])
    delete = _undone_delete(vault, message["undone"])
    if delete.vault_key != message["vault_key"]:
        raise Unapplied("VAULT_KEY_MISMATCH")
    if WithdrawalEvent.objects.filter(kind=WithdrawalKind.REINSTATED, **delete.link).exists():
        return
    occurred_at = parse_timestamp(message["occurred_at"])
    _record_withdrawal(delete.event(WithdrawalKind.REINSTATED, occurred_at=occurred_at))


def apply_vault_removed(message: VaultRemovedMessage) -> None:
    """The vault was removed by hand. Its rows are kept."""
    vault = _locked_vault(message["vault_id"])
    if vault.state == VaultState.REMOVED:
        return
    vault.state = VaultState.REMOVED
    vault.removed_at = parse_timestamp(message["removed_at"])
    vault.save(update_fields=["state", "removed_at"])


APPLIERS = {
    "action_result": apply_action_result,
    "command_result": apply_command_result,
    "transport_key_published": apply_transport_key_published,
    "entry_reinstated": apply_entry_reinstated,
    "vault_removed": apply_vault_removed,
}


class _Delete(NamedTuple):
    """A delete the vault carried out or undid: a device delete, by its ledger row, or an admin delete, by its
    command."""

    application: Application
    vault_key: str
    source: str  # a WithdrawalSource
    link: dict  # source_action or source_command, for the WithdrawalEvent
    reason: str = ""

    def event(self, kind, *, occurred_at):
        """An unsaved withdrawal event for this delete, at `occurred_at` on the vault's clock."""
        return WithdrawalEvent(
            application=self.application,
            vault_key=self.vault_key,
            kind=kind,
            source=self.source,
            reason=self.reason if kind == WithdrawalKind.WITHDRAWN else "",
            occurred_at=occurred_at,
            **self.link,
        )


def _device_delete(action):
    return _Delete(action.application, action.vault_key, WithdrawalSource.DEVICE, {"source_action": action})


def _admin_delete(command):
    return _Delete(
        _application_of(command),
        command.args["vault_key"],
        WithdrawalSource.ADMIN,
        {"source_command": command},
        command.args["reason"],
    )


def _undone_delete(vault, undone):
    """The delete an entry_reinstated undid, by its action_id or command_id, or Unapplied if PersonalID doesn't have
    it."""
    action = (
        IdentityAction.objects.select_related("application")
        .filter(vault=vault, action_id=undone, type=ActionType.DELETE)
        .first()
    )
    if action is not None:
        return _device_delete(action)
    command = _delete_command(vault, undone)
    if command is None:
        raise Unapplied("UNDONE_UNKNOWN")
    return _admin_delete(command)


def _record_withdrawal(event):
    """Record a withdrawn or reinstated event, and set its vault key's ledger rows to the state all its events give.
    Standard queues don't keep order, and a message can come back from the dead-letter queue days later, so every
    event is recorded and the vault's clock decides, not arrival."""
    vault_id = event.application.vault_id
    Vault.objects.select_for_update().only("pk").get(pk=vault_id)  # one vault key's events at a time
    event.save()
    events = WithdrawalEvent.objects.filter(vault_id=vault_id, vault_key=event.vault_key)
    rows = IdentityAction.objects.filter(vault_id=vault_id, vault_key=event.vault_key)
    rows.update(withdrawn_at=_withdrawn_at(events))


def _withdrawn_at(events):
    """When a vault key's current withdrawal began, from all its events, or None if it isn't withdrawn. The newest
    event on the vault's clock decides, and a withdrawal wins a tie: the key is withdrawn from its first withdrawal
    at or after its latest reinstatement."""
    latest_reinstatement = events.filter(kind=WithdrawalKind.REINSTATED).aggregate(at=Max("occurred_at"))["at"]
    withdrawals = events.filter(kind=WithdrawalKind.WITHDRAWN)
    if latest_reinstatement is not None:
        withdrawals = withdrawals.filter(occurred_at__gte=latest_reinstatement)
    return withdrawals.aggregate(at=Min("occurred_at"))["at"]


def _locked_vault(vault_id):
    vault = Vault.objects.select_for_update().filter(vault_id=vault_id).first()
    if vault is None:
        raise Unapplied("VAULT_UNKNOWN")
    return vault


def _delete_command(vault, undone):
    try:
        command_id = uuid.UUID(undone)
    except ValueError:
        return None
    return VaultCommand.objects.filter(vault=vault, command_id=command_id, command="delete_entry").first()


def _application_of(command):
    application = Application.objects.filter(
        vault_id=command.vault_id, application_id=command.args["application_id"]
    ).first()
    if application is None:
        raise Unapplied("APPLICATION_UNKNOWN")
    return application
