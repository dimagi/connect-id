import json
from contextlib import contextmanager
from unittest import mock

import boto3
import identity_protocols_vectors as vectors
import pytest
from moto import mock_aws

from identity import sqs, tasks

VAULT_REGION = "eu-west-1"


class VaultQueues:
    """The vault's queues in moto, for tests: read what PersonalID sent, and put what the vault would send."""

    def __init__(self, client, urls):
        self.client = client
        self.urls = urls

    def sent(self):
        """Every message in the inbox, parsed, taking them off it."""
        messages = []
        while batch := self.client.receive_message(QueueUrl=self.urls["inbox"], MaxNumberOfMessages=10).get(
            "Messages", []
        ):
            for message in batch:
                messages.append(json.loads(message["Body"]))
                self.client.delete_message(QueueUrl=self.urls["inbox"], ReceiptHandle=message["ReceiptHandle"])
        return messages

    def put(self, queue, message):
        """Put a message on the outbox or its DLQ: a dict sent as JSON, or a body as it is."""
        body = message if isinstance(message, str) else json.dumps(message)
        return self.client.send_message(QueueUrl=self.urls[queue], MessageBody=body)["MessageId"]

    def count(self, queue):
        """How many messages the queue holds, visible or not."""
        attributes = self.client.get_queue_attributes(
            QueueUrl=self.urls[queue],
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        return int(attributes["ApproximateNumberOfMessages"]) + int(
            attributes["ApproximateNumberOfMessagesNotVisible"]
        )


@pytest.fixture
def vault_queues(settings, monkeypatch):
    """The vault's inbox, outbox and outbox DLQ in moto, with PersonalID's settings pointing at them. Without this
    fixture the queue URLs are unset (the root `production_behaviour` fixture)."""
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    # The SQS client is cached per process; these tests' clients use moto's credentials.
    sqs._cached_client.cache_clear()
    with mock_aws():
        client = boto3.client("sqs", region_name=VAULT_REGION)
        urls = {
            name: client.create_queue(QueueName=f"vault-{name}")["QueueUrl"] for name in ("inbox", "outbox", "dlq")
        }
        settings.IDENTITY_VAULT_REGION = VAULT_REGION
        settings.IDENTITY_VAULT_INBOX_URL = urls["inbox"]
        settings.IDENTITY_VAULT_OUTBOX_URL = urls["outbox"]
        settings.IDENTITY_VAULT_OUTBOX_DLQ_URL = urls["dlq"]
        yield VaultQueues(client, urls)
    sqs._cached_client.cache_clear()


@pytest.fixture
def offline_credentials(monkeypatch):
    """For a client made outside moto: dummy credentials, no profile, and no lookup on EC2's metadata service, so
    making it never reaches for real AWS credentials."""
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    sqs._cached_client.cache_clear()
    yield
    sqs._cached_client.cache_clear()


@pytest.fixture
def committed(django_capture_on_commit_callbacks):
    """A context that runs what its block queued on commit as it ends, as if its transaction had committed: a test's
    own transaction never commits. The vault send tasks aren't queued on the broker."""

    @contextmanager
    def run():
        with (
            mock.patch.object(tasks.send_vault_command, "delay"),
            mock.patch.object(tasks.send_flag_notice, "delay"),
            django_capture_on_commit_callbacks(execute=True),
        ):
            yield

    return run


# identity-protocols' TEST-ONLY transport key pair, which opens the test vectors' envelopes. It protects nothing.
TEST_TRANSPORT_KEY = vectors.transport_test_keys()["keys"]["test-transport"]


def phone_config(member):
    """The parts of an Application config the scripted phone reads, for `member`, with the TEST-ONLY transport key as
    the vault's t1."""
    return {
        "application_id": member.application.application_id,
        "encryption": {
            "kid": f"{member.application.vault.vault_id}:t1",
            "public_key": TEST_TRANSPORT_KEY["public_key_spki"],
        },
        "member": {"uaid": member.uaid},
        "resources": [],
    }
