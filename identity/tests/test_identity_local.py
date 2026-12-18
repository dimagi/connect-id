"""scripts/identity_local.py's settings for PersonalID, read from the vault's local queues, and its checks. Nothing
here starts a process: its run against the vault's harness is checked by hand."""

import json

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError
from moto import mock_aws

from identity.apps import check_capture_app
from scripts import identity_local


@pytest.fixture
def vault_harness_queues(offline_credentials):
    with mock_aws():
        client = boto3.client("sqs", region_name=identity_local.VAULT_REGION)
        names = (identity_local.INBOX_QUEUE, identity_local.OUTBOX_QUEUE)
        yield client, {name: client.create_queue(QueueName=name)["QueueUrl"] for name in names}


def test_points_personalid_at_the_vaults_local_queues(vault_harness_queues):
    client, urls = vault_harness_queues

    settings = identity_local.local_settings(client)

    assert (settings["IDENTITY_VAULT_INBOX_URL"], settings["IDENTITY_VAULT_OUTBOX_URL"]) == (
        urls[identity_local.INBOX_QUEUE],
        urls[identity_local.OUTBOX_QUEUE],
    )
    assert (settings["DEBUG"], settings["IDENTITY_VAULT_ENVIRONMENT"]) == ("True", "local")
    assert settings["IDENTITY_SQS_ENDPOINT_URL"] == identity_local.MOTO_ENDPOINT


def test_names_a_capture_app_so_the_config_lists_the_application(vault_harness_queues, settings):
    client, _ = vault_harness_queues
    settings.IDENTITY_CAPTURE_APP = json.loads(identity_local.local_settings(client)["IDENTITY_CAPTURE_APP"])

    assert check_capture_app(None) == []


@pytest.mark.parametrize("variable", ["AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"])
def test_keeps_the_developers_aws_identity_from_personalid(vault_harness_queues, monkeypatch, variable):
    client, _ = vault_harness_queues
    monkeypatch.setenv(variable, "real-account")
    monkeypatch.setattr(identity_local, "moto_client", lambda: client)

    env, _ = identity_local.personalid_env()

    assert variable not in env
    assert env["AWS_ACCESS_KEY_ID"] == identity_local.LOCAL_CREDENTIALS["AWS_ACCESS_KEY_ID"]


def test_says_where_it_looked_when_the_queues_arent_there(monkeypatch):
    def unreachable(client):
        raise EndpointConnectionError(endpoint_url=identity_local.MOTO_ENDPOINT)

    monkeypatch.setattr(identity_local, "local_settings", unreachable)

    with pytest.raises(SystemExit, match="aren't on its moto server at http://127.0.0.1:54500"):
        identity_local.personalid_env()


def test_refuses_a_directory_that_isnt_a_vault_checkout(tmp_path, monkeypatch):
    monkeypatch.setattr(identity_local.shutil, "which", lambda tool: f"/usr/bin/{tool}")

    with pytest.raises(SystemExit, match="isn't an identity-vault checkout"):
        identity_local.check_tools(tmp_path)


def test_needs_docker_and_make(tmp_path, monkeypatch):
    monkeypatch.setattr(identity_local.shutil, "which", lambda tool: None)

    with pytest.raises(SystemExit, match="Needs docker and make on the PATH"):
        identity_local.check_tools(tmp_path)
