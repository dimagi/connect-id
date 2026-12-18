"""What PersonalID sends to the vault's inbox: actions, commands and flag notices. See docs/identity/vault-channel.md.

An action is sent within its submission's request (`identity.submissions`), by `send_action`, and never stored.

Commands and flag notices are each written first, as a pending `VaultCommand` or a flagged `SubmissionRejection`, and
the message is checked at that point against identity-protocols' inbox schemas, so a message the vault would refuse
is never stored. Once the transaction commits, a Celery task sends it (`identity.tasks`), and a beat task re-sends
whatever is still unsent a minute later (`resend_unsent`). A message is marked sent only after SQS has taken it. The
vault processes each action, command and flag notice once, by its ID, so sending one twice is harmless.

When SQS fails, a send raises `InboxUnavailable` after logging the error by its class and code: a timeout or a
throttle as a warning, retried by the next re-send (an action by the phone's replay instead); a missing grant or
queue at ERROR, which reaches Sentry.
"""

import logging
import time
from datetime import timedelta

import sentry_sdk
from django.db.models import Q
from django.utils import timezone
from identity_protocols import messages

from identity import sqs
from identity.models import (
    ActionState,
    ApplicationMember,
    CommandState,
    IdentityAction,
    SubmissionRejection,
    VaultCommand,
)
from identity.timestamps import format_timestamp

logger = logging.getLogger(__name__)

RESEND_AFTER = timedelta(minutes=1)
RESEND_BATCH = 100
# A re-send run stops starting sends after this long, inside its one-minute schedule.
RESEND_TIME_LIMIT_SECONDS = 30

UNSENT_FLAG_NOTICE = Q(flagged=True, flag_id__isnull=False, flag_sent_at=None)


class InboxUnavailable(Exception):
    """A message wasn't sent: SQS didn't take it, or, for an action, the inbox is unset. It has been logged; the
    message stays unsent."""


def action_message(action, envelope):
    """The inbox message for an accepted action: its envelope, unchanged, with the submitter's `uaid` and
    PersonalID's `received_at` from the first receipt. No username or metadata. `action` needn't be saved."""
    return {
        "ver": 1,
        "type": "action",
        "action_id": action.action_id,
        "submitter_uaid": action.submitter.uaid,
        "received_at": format_timestamp(action.received_at),
        "envelope_sha256": action.envelope_sha256,
        "envelope": envelope,
    }


def command_message(command):
    """The inbox message for a command. Its issuer is a PersonalID primary key, never a username: the vault logs it
    as who issued the command, and its log carries no usernames."""
    if command.issued_by_user_id is not None:
        issued_by = {"kind": "personalid_admin", "ref": str(command.issued_by_user_id)}
    else:
        issued_by = {"kind": "identity_client", "ref": str(command.issued_by_client_id)}
    return {
        "ver": 1,
        "type": "command",
        "command_id": str(command.command_id),
        "command": command.command,
        "issued_at": format_timestamp(command.issued_at),
        "issued_by": issued_by,
        "args": command.args,
    }


def flag_message(rejection, flag_id=None):
    """The flag notice for a flagged refusal, under `flag_id` or the refusal's own. It carries IDs and digests: no
    envelope, metadata or username."""
    member = ApplicationMember.objects.get(application_id=rejection.application_id, user_id=rejection.user_id)
    message = {
        "ver": 1,
        "type": "flag",
        "flag_id": str(flag_id or rejection.flag_id),
        "code": rejection.code,
        "vault_id": rejection.vault.vault_id,
        "application_id": rejection.application.application_id,
        "submitter_uaid": member.uaid,
        "received_at": format_timestamp(rejection.received_at),
        "action_type": rejection.type,
        "action_id": rejection.claimed_action_id,
        "vault_key": rejection.claimed_vault_key,
        "related_action_id": rejection.related_action_full_id,
        "envelope_sha256": rejection.envelope_sha256,
    }
    return {name: value for name, value in message.items() if value is not None}


def check(message):
    """Raise identity-protocols' ProtocolError if the vault would refuse the message."""
    messages.check_message("inbox", message)


def send_action(action, envelope):
    """Send an accepted action to the inbox now, and mark its ledger row enqueued. Raises InboxUnavailable if it wasn't
    sent, the inbox being unset or SQS not taking it; the row then stays received until the phone's replay."""
    if not _send(action_message(action, envelope), action_id=action.action_id):
        logger.warning("identity vault send skipped: action_id=%s; the inbox URL is unset", action.action_id)
        raise InboxUnavailable
    # Conditional, since the vault's answer may already have moved it on.
    IdentityAction.objects.filter(pk=action.pk, state=ActionState.RECEIVED).update(
        state=ActionState.ENQUEUED, enqueued_at=timezone.now()
    )


def send_command(command_pk):
    """Send a pending command and mark it sent. True if it was sent; False if there was nothing to send, or the inbox
    is unset. Raises InboxUnavailable if SQS didn't take it."""
    command = VaultCommand.objects.filter(pk=command_pk, state=CommandState.PENDING).first()
    if command is None or not _send(command_message(command), command_id=command.command_id):
        return False
    # Conditional, since the vault's answer may already have moved it on.
    VaultCommand.objects.filter(pk=command.pk, state=CommandState.PENDING).update(
        state=CommandState.SENT, sent_at=timezone.now()
    )
    return True


def send_flag_notice(rejection_pk):
    """Send a flagged refusal's notice and mark it sent. True if it was sent; False if there was nothing to send, or
    the inbox is unset. Raises InboxUnavailable if SQS didn't take it."""
    rejection = (
        SubmissionRejection.objects.filter(UNSENT_FLAG_NOTICE, pk=rejection_pk)
        .select_related("vault", "application")
        .first()
    )
    if rejection is None or not _send(flag_message(rejection), flag_id=rejection.flag_id):
        return False
    SubmissionRejection.objects.filter(pk=rejection.pk, flag_sent_at=None).update(flag_sent_at=timezone.now())
    return True


def resend_unsent():
    """Send the commands and flag notices still unsent a minute after they were queued, oldest first.

    Each row is on its own: one that fails is logged by its ID and the error's class, reported to Sentry through
    the identity hook, and passed over. The run ends at the first SQS failure, since the rest would fail too and the
    next run tries again, and starts no send after RESEND_TIME_LIMIT_SECONDS.
    """
    if not sqs.inbox_configured():
        return
    stop_at = time.monotonic() + RESEND_TIME_LIMIT_SECONDS
    for kind, send, pks in (
        ("command", send_command, unsent_commands()),
        ("flag notice", send_flag_notice, unsent_flag_notices()),
    ):
        for pk in pks:
            if time.monotonic() > stop_at:
                return
            try:
                send(pk)
            except InboxUnavailable:
                return
            except Exception as error:
                logger.warning("identity vault re-send skipped a %s: pk=%s error=%s", kind, pk, type(error).__name__)
                sentry_sdk.capture_exception(error)


def unsent_commands():
    """Pending commands issued more than a minute ago, oldest first."""
    cutoff = timezone.now() - RESEND_AFTER
    unsent = VaultCommand.objects.filter(state=CommandState.PENDING, issued_at__lte=cutoff).order_by("issued_at")
    return list(unsent.values_list("pk", flat=True)[:RESEND_BATCH])


def unsent_flag_notices():
    """Flag notices queued more than a minute ago and not yet sent, oldest first."""
    cutoff = timezone.now() - RESEND_AFTER
    unsent = SubmissionRejection.objects.filter(UNSENT_FLAG_NOTICE, received_at__lte=cutoff).order_by("received_at")
    return list(unsent.values_list("pk", flat=True)[:RESEND_BATCH])


def _send(message, **ids):
    """Check and send one message. False, without a log, while the inbox URL is unset. Raises InboxUnavailable,
    after logging the error by its class and code, if SQS didn't take it."""
    if not sqs.inbox_configured():
        return False
    check(message)
    try:
        sqs.send_to_inbox(message)
    except sqs.ERRORS as error:
        named = " ".join(f"{name}={value}" for name, value in ids.items())
        if sqs.is_permanent(error):
            logger.error(
                "identity vault send failed: %s %s; check the inbox's URL and grant", named, sqs.describe(error)
            )
        else:
            logger.warning("identity vault send failed: %s %s; it stays unsent", named, sqs.describe(error))
        raise InboxUnavailable from None
    return True
