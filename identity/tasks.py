import logging
from functools import partial

from celery import shared_task
from django.db import transaction
from kombu.exceptions import OperationalError as KombuOperationalError

from identity import inbox, outbox, sqs

logger = logging.getLogger(__name__)


@shared_task
def drain_vault_outbox():
    """Drain the vault's outbox, applying each message. Does nothing, and logs that, while the outbox's
    URL is unset."""
    queue = sqs.outbox()
    if queue is None:
        logger.info("identity outbox drain: not configured")
        return None
    return outbox.run_drain("outbox", queue)


@shared_task
def drain_vault_outbox_dlq():
    """Drain the outbox's dead-letter queue the same way, when an admin asks. Nobody redrives it by hand: that needs
    the right to send to the outbox, which carries key-publication authority, since a published key activates a
    vault."""
    queue = sqs.outbox_dlq()
    if queue is None:
        logger.info("identity outbox DLQ drain: not configured")
        return None
    return outbox.run_drain("outbox DLQ", queue)


@shared_task
def send_vault_command(command_pk):
    try:
        inbox.send_command(command_pk)
    except inbox.InboxUnavailable:
        pass  # logged; the re-send task sends it


@shared_task
def send_flag_notice(rejection_pk):
    try:
        inbox.send_flag_notice(rejection_pk)
    except inbox.InboxUnavailable:
        pass  # logged; the re-send task sends it


# A backstop: the run itself stops starting sends after inbox.RESEND_TIME_LIMIT_SECONDS.
@shared_task(time_limit=60)
def resend_unsent_vault_messages():
    """Send the commands and flag notices still unsent a minute after they were queued."""
    inbox.resend_unsent()


def send_on_commit(task, pk):
    """Queue the task once the current transaction commits, as users.models does for pushes."""
    transaction.on_commit(partial(_queue, task, pk))


def _queue(task, pk):
    # The row is already saved, so if the broker is down the re-send task sends it instead.
    try:
        task.delay(pk)
    except KombuOperationalError:
        logger.warning("identity: %s not queued for %s; the re-send task will send it", task.name, pk)
