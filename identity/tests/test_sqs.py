import os
import subprocess
import sys

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from django.conf import settings as django_settings
from django.core import checks

from identity import sqs
from identity.apps import check_vault_environment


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


def test_a_local_endpoint_needs_debug():
    env = {
        **os.environ,
        "IDENTITY_SQS_ENDPOINT_URL": "http://localhost:5000",
        "DEBUG": "False",
        # Settings checks this one first; a developer's .env may turn it on.
        "PLAYSTORE_INTEGRITY_DISABLED": "False",
    }
    result = subprocess.run(
        [sys.executable, "-c", "import connectid.settings"],
        cwd=django_settings.BASE_DIR,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "IDENTITY_SQS_ENDPOINT_URL requires DEBUG=True" in result.stderr


def test_calls_are_bounded(settings, offline_credentials):
    settings.IDENTITY_VAULT_REGION = "eu-west-1"
    for client, read_timeout in ((sqs._client(5), 5), (sqs.Queue("https://example.invalid/q")._client, 7)):
        config = client.meta.config
        assert config.connect_timeout == 2
        assert config.read_timeout == read_timeout
        assert config.retries == {"total_max_attempts": 2, "mode": "standard"}
        assert client.meta.region_name == "eu-west-1"


def test_a_receive_waits_at_most_two_seconds_and_less_than_its_read_timeout():
    assert sqs.LONG_POLL_SECONDS == 2
    assert sqs.RECEIVE_READ_TIMEOUT_SECONDS > sqs.LONG_POLL_SECONDS


def test_one_client_per_timeout(settings, offline_credentials):
    settings.IDENTITY_VAULT_REGION = "eu-west-1"

    assert sqs._client(5) is sqs._client(5)
    assert sqs._client(5) is not sqs._client(7)
    settings.IDENTITY_VAULT_REGION = "eu-west-2"
    assert sqs._client(5).meta.region_name == "eu-west-2"


def test_nothing_is_configured_while_the_urls_are_unset():
    assert not sqs.inbox_configured()
    assert sqs.outbox() is None
    assert sqs.outbox_dlq() is None


@pytest.mark.parametrize(
    "error, permanent, described",
    [
        (
            ClientError({"Error": {"Code": "AccessDenied", "Message": "arn:aws:iam::1:x"}}, "SendMessage"),
            True,
            "AccessDenied",
        ),
        (ClientError({"Error": {"Code": "AWS.SimpleQueueService.NonExistentQueue"}}, "SendMessage"), True, None),
        (ClientError({"Error": {"Code": "ThrottlingException"}}, "SendMessage"), False, None),
        (EndpointConnectionError(endpoint_url="https://sqs.eu-west-1.amazonaws.com/1/q"), False, None),
    ],
)
def test_errors_are_told_apart_and_described_by_class_and_code(error, permanent, described):
    assert sqs.is_permanent(error) is permanent
    code = sqs.error_code(error)
    assert sqs.describe(error) == f"error={type(error).__name__} code={code}"
    assert "arn:" not in sqs.describe(error) and "amazonaws" not in sqs.describe(error)
    if described:
        assert code == described


def test_a_message_goes_to_the_inbox_as_compact_json(vault_queues):
    sqs.send_to_inbox({"ver": 1, "type": "flag", "code": "ID_COLLISION"})

    body = vault_queues.client.receive_message(QueueUrl=vault_queues.urls["inbox"])["Messages"][0]["Body"]
    assert body == '{"ver":1,"type":"flag","code":"ID_COLLISION"}'


def test_the_outbox_is_received_from_and_deleted_from(vault_queues):
    vault_queues.put("outbox", {"ver": 1})
    outbox = sqs.outbox()

    [message] = outbox.receive(wait_seconds=0)
    outbox.delete(message)

    assert message["Body"] == '{"ver": 1}'
    assert vault_queues.count("outbox") == 0
    assert sqs.outbox_dlq().url == vault_queues.urls["dlq"]


@pytest.mark.parametrize("environment, errors", [("production", 0), ("local", 0), ("prod", 1)])
def test_the_vault_environment_is_checked(settings, environment, errors):
    settings.IDENTITY_VAULT_ENVIRONMENT = environment

    found = check_vault_environment(None)

    assert len(found) == errors
    assert all(error.id == "identity.E001" and error.level == checks.ERROR for error in found)
