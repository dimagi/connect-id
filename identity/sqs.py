"""PersonalID's client for the vault's queues.

PersonalID sends commands and flag notices to the vault's inbox, and drains results and events from its outbox,
with the instance role's credentials. Every call to the vault's region is bounded: 2 seconds to connect and 2
attempts in all. A send waits at most 5 seconds for its reply. A receive waits at most 2 seconds for messages,
so its read timeout is 7 seconds. One client per timeout is kept for the process.

With a queue's URL unset, nothing is sent to it or read from it (`inbox_configured`, `outbox`, `outbox_dlq`).

An SQS error's text can name the queue and the vault account, so it is only ever reported by its class and code
(`describe`).
"""

from functools import lru_cache

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings
from identity_protocols.encoding import dumps_compact

CONNECT_TIMEOUT_SECONDS = 2
SEND_READ_TIMEOUT_SECONDS = 5
LONG_POLL_SECONDS = 2
RECEIVE_READ_TIMEOUT_SECONDS = LONG_POLL_SECONDS + SEND_READ_TIMEOUT_SECONDS
ATTEMPTS = 2
MAX_MESSAGES_PER_RECEIVE = 10  # SQS's own limit

ERRORS = (BotoCoreError, ClientError)
# Errors no retry fixes: a missing grant or a wrong queue URL.
PERMANENT_ERROR_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"}
)


def error_code(error):
    """A ClientError's code, such as AccessDenied; None for an error below the API, such as a timeout."""
    return error.response.get("Error", {}).get("Code") if isinstance(error, ClientError) else None


def is_permanent(error):
    return error_code(error) in PERMANENT_ERROR_CODES


def describe(error):
    """An SQS error by its class and code only."""
    return f"error={type(error).__name__} code={error_code(error)}"


def _client(read_timeout):
    return _cached_client(read_timeout, settings.IDENTITY_VAULT_REGION, settings.IDENTITY_SQS_ENDPOINT_URL or None)


@lru_cache
def _cached_client(read_timeout, region, endpoint_url):
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=read_timeout,
        retries={"total_max_attempts": ATTEMPTS, "mode": "standard"},
    )
    return boto3.client("sqs", region_name=region, endpoint_url=endpoint_url, config=config)


def inbox_configured():
    return bool(settings.IDENTITY_VAULT_INBOX_URL)


def send_to_inbox(message):
    """Send one inbox message, already checked against identity-protocols, as compact JSON."""
    _client(SEND_READ_TIMEOUT_SECONDS).send_message(
        QueueUrl=settings.IDENTITY_VAULT_INBOX_URL, MessageBody=dumps_compact(message)
    )


class Queue:
    """A queue PersonalID receives from and deletes from: the vault's outbox, or the outbox's DLQ."""

    def __init__(self, url):
        self.url = url
        self._client = _client(RECEIVE_READ_TIMEOUT_SECONDS)

    def receive(self, wait_seconds):
        """Up to 10 messages, each a dict with "Body", "MessageId" and "ReceiptHandle"; none if none came."""
        response = self._client.receive_message(
            QueueUrl=self.url, MaxNumberOfMessages=MAX_MESSAGES_PER_RECEIVE, WaitTimeSeconds=wait_seconds
        )
        return response.get("Messages", [])

    def delete(self, message):
        self._client.delete_message(QueueUrl=self.url, ReceiptHandle=message["ReceiptHandle"])


def outbox():
    """The vault's outbox, or None while its URL is unset."""
    return Queue(settings.IDENTITY_VAULT_OUTBOX_URL) if settings.IDENTITY_VAULT_OUTBOX_URL else None


def outbox_dlq():
    """The outbox's dead-letter queue, or None while its URL is unset."""
    return Queue(settings.IDENTITY_VAULT_OUTBOX_DLQ_URL) if settings.IDENTITY_VAULT_OUTBOX_DLQ_URL else None
