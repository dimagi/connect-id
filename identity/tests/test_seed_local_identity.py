import secrets
from io import StringIO
from uuid import uuid4

import boto3
import pytest
from django.core.management import CommandError, call_command
from waffle import switch_is_active
from waffle.utils import get_cache

from flags.const import IDENTITY_SERVICES
from identity import sqs
from identity.local import DEMO_PASSWORD, DEMO_USERNAME
from identity.management.commands import seed_local_identity as seed
from identity.models import Application, ApplicationMember, ApplicationStatus, VaultCommand, VaultState
from users.factories import UserFactory

pytestmark = pytest.mark.django_db


@pytest.fixture
def local(settings, monkeypatch):
    """A local PersonalID: DEBUG on, new vaults in the local environment, a local SQS endpoint and no waiting
    between drains. moto doesn't intercept a custom endpoint, so the client goes to its mocked AWS instead. waffle
    caches the switch the seed turns on, and the test's rollback doesn't reach the cache, so it is cleared after."""
    settings.DEBUG = True
    settings.IDENTITY_VAULT_ENVIRONMENT = "local"
    settings.IDENTITY_SQS_ENDPOINT_URL = "http://127.0.0.1:54500"
    monkeypatch.setattr(
        sqs, "_client", lambda read_timeout: boto3.client("sqs", region_name=settings.IDENTITY_VAULT_REGION)
    )
    monkeypatch.setattr(sqs, "LONG_POLL_SECONDS", 0)
    monkeypatch.setattr(seed, "POLL_SECONDS", 0)
    yield
    get_cache().clear()


def run(*args):
    output = StringIO()
    call_command("seed_local_identity", *args, stdout=output)
    return output.getvalue()


def published(vault):
    return {
        "ver": 1,
        "type": "transport_key_published",
        "vault_id": vault.vault_id,
        "kid": f"{vault.vault_id}:t1",
        "alg": "RSA-OAEP-256",
        "public_key": secrets.token_urlsafe(422),
        "signature": None,
        "published_at": "2027-01-15T09:12:03.120Z",
        "command_id": str(uuid4()),
    }


@pytest.mark.parametrize(
    "debug, environment, endpoint",
    [(False, "local", "http://127.0.0.1:54500"), (True, "production", "http://127.0.0.1:54500"), (True, "local", "")],
)
def test_refuses_anywhere_but_locally(settings, debug, environment, endpoint):
    settings.DEBUG = debug
    settings.IDENTITY_VAULT_ENVIRONMENT = environment
    settings.IDENTITY_SQS_ENDPOINT_URL = endpoint

    with pytest.raises(CommandError, match="local only"):
        run("--wait=0")

    assert not Application.objects.exists()


def test_seeds_a_tenant_application_and_demo_member_and_asks_the_vault_for_keys(local, vault_queues):
    output = run("--wait=0")

    application = Application.objects.get()
    assert (application.status, application.vault.state, application.vault.environment) == (
        ApplicationStatus.PROVISIONING,
        VaultState.PENDING_KEYS,
        "local",
    )
    member = ApplicationMember.objects.get(application=application)
    assert str(member.user.phone_number).startswith("+7426")
    assert member.user.username == DEMO_USERNAME and member.user.check_password(DEMO_PASSWORD)
    assert switch_is_active(IDENTITY_SERVICES)
    [sent] = vault_queues.sent()
    assert (sent["command"], sent["args"]["vault_id"]) == ("create_vault", application.vault.vault_id)
    assert VaultCommand.objects.get().issued_by_user.username == seed.ADMIN_USERNAME
    assert application.application_id in output and member.uaid in output


def test_running_it_again_creates_nothing_new_and_changes_no_user(local, vault_queues):
    run("--wait=0")
    first = (Application.objects.get().application_id, ApplicationMember.objects.get().uaid)

    output = run("--wait=0", "--password=another")

    assert (Application.objects.get().application_id, ApplicationMember.objects.get().uaid) == first
    assert len(vault_queues.sent()) == 1
    assert ApplicationMember.objects.get().user.check_password(DEMO_PASSWORD)
    assert "password" not in output


def test_takes_over_no_account(local, vault_queues):
    UserFactory(username=DEMO_USERNAME, phone_number="+14155550123")

    with pytest.raises(CommandError, match="without a demo number"):
        run("--wait=0")


def test_uses_no_admin_that_isnt_a_superuser(local, vault_queues):
    UserFactory(username=seed.ADMIN_USERNAME, phone_number="+74260000009")

    with pytest.raises(CommandError, match="isn't a superuser"):
        run("--wait=0")

    assert not Application.objects.exists()


def test_waits_for_the_vaults_key_then_the_application_is_on(local, vault_queues):
    run("--wait=0")
    vault = Application.objects.get().vault
    vault_queues.put("outbox", published(vault))

    run("--wait=5")

    application = Application.objects.get()
    assert (application.status, application.vault.state) == (ApplicationStatus.ON, VaultState.ACTIVE)


def test_says_so_when_the_key_doesnt_come(local, vault_queues):
    with pytest.raises(CommandError, match="hasn't published its key after 0.2 seconds"):
        run("--wait=0.2")


def test_never_sleeps_past_its_wait(local, vault_queues, monkeypatch):
    slept = []
    monkeypatch.setattr(seed.time, "sleep", slept.append)

    with pytest.raises(CommandError, match="after 0.2 seconds"):
        run("--wait=0.2")

    assert slept and max(slept) <= 0.2


def test_needs_the_vaults_queues(local):
    with pytest.raises(CommandError, match="queues aren't set"):
        run("--wait=0")


def test_names_the_command_the_inbox_didnt_take_and_sends_it_when_run_again(local, vault_queues, monkeypatch):
    send_command = seed.inbox.send_command

    def unavailable(pk):
        raise seed.inbox.InboxUnavailable()

    monkeypatch.setattr(seed.inbox, "send_command", unavailable)
    with pytest.raises(CommandError) as refused:
        run("--wait=0")
    command = VaultCommand.objects.get()
    assert f"create_vault {command.command_id}" in str(refused.value)
    assert "running the seed again sends the rest" in str(refused.value)

    monkeypatch.setattr(seed.inbox, "send_command", send_command)
    run("--wait=0")

    assert vault_queues.count("inbox") == 1
