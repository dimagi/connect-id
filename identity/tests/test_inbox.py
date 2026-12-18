import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest import mock

import pytest
from botocore.exceptions import ClientError
from django.utils import timezone
from identity_protocols import messages
from identity_protocols.envelope import envelope_sha256
from identity_protocols.errors import Code
from kombu.exceptions import OperationalError as KombuOperationalError

from identity import inbox, services, sqs, tasks
from identity.factories import (
    ApplicationFactory,
    ApplicationMemberFactory,
    IdentityActionFactory,
    IdentityClientFactory,
    SubmissionRejectionFactory,
    TransportKeyFactory,
    sha256_hex,
)
from identity.models import ActionState, ApplicationMember, CommandState, SubmissionRejection, VaultCommand
from identity.tests.conftest import phone_config
from identity.timestamps import format_timestamp, parse_timestamp
from scripts.identity_phone import Action, build_upload
from users.factories import UserFactory

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin_user():
    return UserFactory(is_staff=True, is_superuser=True)


@pytest.fixture
def application():
    return ApplicationFactory()


def command_args(command, application):
    vault = application.vault
    if command == "create_vault":
        return {
            "vault_id": vault.vault_id,
            "applications": [{"application_id": application.application_id, "id_schemes": application.id_schemes}],
        }
    if command == "register_application":
        return {
            "vault_id": vault.vault_id,
            "application_id": application.application_id,
            "id_schemes": application.id_schemes,
        }
    if command == "delete_entry":
        return {
            "vault_id": vault.vault_id,
            "application_id": application.application_id,
            "vault_key": f"uk-1-0123456789-{'1b4e28ba-2fa1-41d2-883f-0016d3cca427'}",
            "reason": "consent_withdrawn",
        }
    return {
        "vault_id": vault.vault_id,
        "kid": TransportKeyFactory(vault=vault).kid,
        "retired_at": format_timestamp(timezone.now()),
    }


def issue(application, user, command="create_vault"):
    return services.issue_command(
        VaultCommand(
            vault=application.vault, command=command, args=command_args(command, application), issued_by_user=user
        )
    )


def issued_by_a_client(application, command, args):
    return services.issue_command(
        VaultCommand(vault=application.vault, command=command, args=args, issued_by_client=IdentityClientFactory())
    )


@pytest.fixture
def issued_command(application, admin_user):
    """An admin's create_vault, recorded and not yet sent."""
    return issue(application, admin_user)


class TestCommands:
    def test_a_command_is_sent_once_its_transaction_commits(
        self, vault_queues, application, admin_user, django_capture_on_commit_callbacks
    ):
        with django_capture_on_commit_callbacks() as callbacks:
            command = issue(application, admin_user)
        assert vault_queues.sent() == []
        assert command.state == CommandState.PENDING

        with mock.patch.object(tasks.send_vault_command, "delay", tasks.send_vault_command):
            for callback in callbacks:
                callback()

        [sent] = vault_queues.sent()
        assert sent == inbox.command_message(command)
        command.refresh_from_db()
        assert command.state == CommandState.SENT
        assert command.sent_at is not None

    @pytest.mark.parametrize(
        "command", ["create_vault", "register_application", "delete_entry", "rotate_transport_key"]
    )
    def test_every_command_personalid_sends_passes_the_vault_check(
        self, vault_queues, application, admin_user, command
    ):
        vault_command = issue(application, admin_user, command)
        assert inbox.send_command(vault_command.pk)

        [sent] = vault_queues.sent()
        messages.check_message("inbox", sent)
        assert (sent["type"], sent["command"], sent["command_id"]) == (
            "command",
            command,
            str(vault_command.command_id),
        )
        assert sent["issued_by"] == {"kind": "personalid_admin", "ref": str(admin_user.pk)}

    def test_an_admin_delete_carries_no_case_id(self, vault_queues, application, admin_user):
        inbox.send_command(issue(application, admin_user, "delete_entry").pk)

        [sent] = vault_queues.sent()
        assert set(sent["args"]) == {"vault_id", "application_id", "vault_key", "reason"}

    def test_an_identity_client_is_named_by_its_primary_key(self, vault_queues, application):
        command = issued_by_a_client(application, "create_vault", command_args("create_vault", application))

        client = command.issued_by_client
        assert inbox.command_message(command)["issued_by"] == {"kind": "identity_client", "ref": str(client.pk)}

    @pytest.mark.parametrize("command, args", [("delete_entry", None), ("create_vault", {"vault_id": "vlt_x"})])
    def test_a_command_the_vault_would_refuse_is_never_stored(self, application, command, args):
        args = args or command_args(command, application)
        with pytest.raises(services.IdentityChangeRefused) as refused:
            # An identity client may only provision; and malformed args are refused too.
            issued_by_a_client(application, command, args)

        assert refused.value.code == Code.ARGS_INVALID
        assert not VaultCommand.objects.exists()

    def test_a_sent_command_isnt_sent_again(self, vault_queues, issued_command):
        assert inbox.send_command(issued_command.pk)
        assert not inbox.send_command(issued_command.pk)

        assert len(vault_queues.sent()) == 1

    def test_an_unsent_command_is_sent_again_after_a_minute(self, vault_queues, issued_command):
        command = issued_command
        tasks.resend_unsent_vault_messages()
        assert vault_queues.sent() == []

        VaultCommand.objects.filter(pk=command.pk).update(issued_at=timezone.now() - timedelta(seconds=61))
        tasks.resend_unsent_vault_messages()

        [sent] = vault_queues.sent()
        assert sent["command_id"] == str(command.command_id)
        command.refresh_from_db()
        assert command.state == CommandState.SENT

    @pytest.mark.parametrize(
        "failure",
        [
            ("AccessDenied", logging.ERROR),
            ("AWS.SimpleQueueService.NonExistentQueue", logging.ERROR),
            ("ThrottlingException", logging.WARNING),
        ],
    )
    def test_a_failed_send_leaves_the_command_unsent(self, vault_queues, issued_command, caplog, failure):
        command = issued_command
        code, level = failure
        error = ClientError({"Error": {"Code": code, "Message": vault_queues.urls["inbox"]}}, "SendMessage")

        with (
            mock.patch.object(sqs, "send_to_inbox", side_effect=error),
            caplog.at_level(logging.WARNING, logger="identity.inbox"),
            pytest.raises(inbox.InboxUnavailable),
        ):
            inbox.send_command(command.pk)

        command.refresh_from_db()
        assert command.state == CommandState.PENDING
        [record] = caplog.records
        assert record.levelno == level
        assert f"command_id={command.command_id}" in caplog.text
        assert f"error=ClientError code={code}" in caplog.text
        assert vault_queues.urls["inbox"] not in caplog.text

    def test_the_send_task_leaves_a_failed_send_to_the_resend(self, vault_queues, issued_command, monkeypatch):
        error = ClientError({"Error": {"Code": "ThrottlingException", "Message": ""}}, "SendMessage")
        monkeypatch.setattr(sqs, "send_to_inbox", mock.Mock(side_effect=error))

        tasks.send_vault_command(issued_command.pk)

        issued_command.refresh_from_db()
        assert issued_command.state == CommandState.PENDING

    def test_a_command_answered_while_it_was_sent_isnt_marked_sent(self, vault_queues, issued_command, monkeypatch):
        def answered_meanwhile(message):
            VaultCommand.objects.filter(pk=issued_command.pk).update(state=CommandState.ACKNOWLEDGED)

        monkeypatch.setattr(sqs, "send_to_inbox", mock.Mock(side_effect=answered_meanwhile))

        assert inbox.send_command(issued_command.pk)

        issued_command.refresh_from_db()
        assert issued_command.state == CommandState.ACKNOWLEDGED
        assert issued_command.sent_at is None

    def test_nothing_is_sent_while_the_inbox_is_unset(self, issued_command):
        assert not inbox.send_command(issued_command.pk)

        issued_command.refresh_from_db()
        assert issued_command.state == CommandState.PENDING

    def test_a_broker_outage_leaves_it_to_the_resend(
        self, application, admin_user, django_capture_on_commit_callbacks, caplog
    ):
        with (
            mock.patch.object(tasks.send_vault_command, "delay", side_effect=KombuOperationalError),
            caplog.at_level(logging.WARNING, logger="identity.tasks"),
            django_capture_on_commit_callbacks(execute=True),
        ):
            command = issue(application, admin_user)

        assert "the re-send task will send it" in caplog.text
        command.refresh_from_db()
        assert command.state == CommandState.PENDING


@pytest.fixture
def collision():
    """A flagged collision: a member's enrolment whose vault key's slug another tenant's action already holds."""
    earlier = IdentityActionFactory()
    member = ApplicationMemberFactory()
    return SubmissionRejectionFactory(
        user=member.user,
        application=member.application,
        code="ID_COLLISION",
        flagged=True,
        type="enroll",
        claimed_action_id=f"uk-1-{member.uaid}-2c5ea4c0-4067-41ac-9e15-87a7e6a5c4e1",
        claimed_vault_key=f"uk-1-{member.uaid}-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        related_action=earlier,
        related_action_full_id=earlier.action_id,
        envelope_sha256=sha256_hex(),
    )


class TestFlagNotices:
    def test_a_flag_notice_is_sent_with_ids_only(self, vault_queues, collision, django_capture_on_commit_callbacks):
        with django_capture_on_commit_callbacks() as callbacks:
            services.queue_flag_notice(collision)
        with mock.patch.object(tasks.send_flag_notice, "delay", tasks.send_flag_notice):
            for callback in callbacks:
                callback()

        [sent] = vault_queues.sent()
        messages.check_message("inbox", sent)
        member_uaid = collision.application.members.get(user=collision.user).uaid
        assert sent == {
            "ver": 1,
            "type": "flag",
            "flag_id": str(collision.flag_id),
            "code": "ID_COLLISION",
            "vault_id": collision.vault.vault_id,
            "application_id": collision.application.application_id,
            "submitter_uaid": member_uaid,
            "received_at": format_timestamp(collision.received_at),
            "action_type": "enroll",
            "action_id": collision.claimed_action_id,
            "vault_key": collision.claimed_vault_key,
            "related_action_id": collision.related_action_full_id,
            "envelope_sha256": collision.envelope_sha256,
        }
        collision.refresh_from_db()
        assert collision.flag_sent_at is not None

    def test_a_flag_notice_keeps_its_flag_id_when_sent_again(self, vault_queues, collision):
        services.queue_flag_notice(collision)
        flag_id = collision.flag_id
        SubmissionRejection.objects.filter(pk=collision.pk).update(received_at=timezone.now() - timedelta(minutes=2))
        services.queue_flag_notice(collision)
        tasks.resend_unsent_vault_messages()

        [sent] = vault_queues.sent()
        assert sent["flag_id"] == str(flag_id)
        assert not inbox.send_flag_notice(collision.pk)

    def test_a_notice_sent_meanwhile_keeps_its_first_sent_time(self, vault_queues, collision, monkeypatch):
        services.queue_flag_notice(collision)
        first_sent_at = timezone.now() - timedelta(seconds=5)

        def sent_meanwhile(message):
            SubmissionRejection.objects.filter(pk=collision.pk).update(flag_sent_at=first_sent_at)

        # The notice is read as unsent, then another send marks it sent before this one does.
        monkeypatch.setattr(sqs, "send_to_inbox", mock.Mock(side_effect=sent_meanwhile))

        assert inbox.send_flag_notice(collision.pk)

        collision.refresh_from_db()
        assert collision.flag_sent_at == first_sent_at

    def test_only_a_flagged_refusal_has_a_notice(self):
        with pytest.raises(services.IdentityChangeRefused) as refused:
            services.queue_flag_notice(SubmissionRejectionFactory(flagged=False))

        assert refused.value.code == "NOT_FLAGGED"

    def test_a_notice_the_vault_would_refuse_isnt_given_a_flag_id(self, collision):
        collision.type = None

        with pytest.raises(services.IdentityChangeRefused) as refused:
            services.queue_flag_notice(collision)

        assert refused.value.code == Code.MESSAGE_INVALID
        assert collision.flag_id is None
        collision.refresh_from_db()
        assert collision.flag_id is None


def make_unsent(*commands):
    """Leave the commands pending for over a minute, so the re-send picks them up, oldest first."""
    for age, command in enumerate(reversed(commands), start=61):
        VaultCommand.objects.filter(pk=command.pk).update(issued_at=timezone.now() - timedelta(seconds=age))


class TestResend:
    def test_a_row_that_fails_is_passed_over(self, vault_queues, admin_user, collision, caplog):
        broken, good = issue(collision.application, admin_user), issue(collision.application, admin_user)
        # Args the vault would refuse, stored before the check, and a notice whose member has gone.
        VaultCommand.objects.filter(pk=broken.pk).update(args={})
        services.queue_flag_notice(collision)
        SubmissionRejection.objects.filter(pk=collision.pk).update(received_at=timezone.now() - timedelta(minutes=2))
        ApplicationMember.objects.filter(application=collision.application, user=collision.user).delete()
        make_unsent(broken, good)

        with (
            mock.patch.object(inbox.sentry_sdk, "capture_exception") as captured,
            caplog.at_level(logging.WARNING, logger="identity.inbox"),
        ):
            tasks.resend_unsent_vault_messages()

        [sent] = vault_queues.sent()
        assert sent["command_id"] == str(good.command_id)
        assert f"command: pk={broken.pk} error=ProtocolError" in caplog.text
        assert f"flag notice: pk={collision.pk} error=DoesNotExist" in caplog.text
        assert captured.call_count == 2
        broken.refresh_from_db()
        assert broken.state == CommandState.PENDING

    def test_a_run_ends_at_the_first_sqs_failure(self, vault_queues, application, admin_user, monkeypatch):
        commands = [issue(application, admin_user) for _ in range(3)]
        make_unsent(*commands)
        error = ClientError({"Error": {"Code": "ThrottlingException", "Message": ""}}, "SendMessage")
        send = mock.Mock(side_effect=error)
        monkeypatch.setattr(sqs, "send_to_inbox", send)

        tasks.resend_unsent_vault_messages()

        assert send.call_count == 1
        assert set(VaultCommand.objects.values_list("state", flat=True)) == {CommandState.PENDING}

    def test_a_run_starts_no_send_after_its_time_limit(self, vault_queues, application, admin_user, monkeypatch):
        first, second = issue(application, admin_user), issue(application, admin_user)
        make_unsent(first, second)
        clock = SimpleNamespace(now=0.0)
        monkeypatch.setattr(inbox, "time", SimpleNamespace(monotonic=lambda: clock.now))

        def slow_send(message):
            clock.now += inbox.RESEND_TIME_LIMIT_SECONDS + 1

        monkeypatch.setattr(sqs, "send_to_inbox", mock.Mock(side_effect=slow_send))

        tasks.resend_unsent_vault_messages()

        first.refresh_from_db()
        second.refresh_from_db()
        assert (first.state, second.state) == (CommandState.SENT, CommandState.PENDING)

    def test_the_task_has_a_time_limit(self):
        assert tasks.resend_unsent_vault_messages.time_limit is not None


class TestTimestamps:
    def test_written_to_the_millisecond_in_utc(self):
        moment = datetime(2027, 1, 15, 9, 12, 3, 120456, tzinfo=UTC)
        assert format_timestamp(moment) == "2027-01-15T09:12:03.120Z"

    @pytest.mark.parametrize(
        "text, microsecond",
        [("2027-01-15T09:12:03Z", 0), ("2027-01-15T09:12:03.1Z", 100000), ("2027-01-15T09:12:03.123456789Z", 123456)],
    )
    def test_read_with_any_fraction(self, text, microsecond):
        assert parse_timestamp(text) == datetime(2027, 1, 15, 9, 12, 3, microsecond, tzinfo=UTC)

    @pytest.mark.parametrize("text", ["2027-01-15T09:12:03", "2027-01-15T09:12:03+00:00", "2027-01-15 09:12:03Z"])
    def test_anything_else_is_refused(self, text):
        with pytest.raises(ValueError):
            parse_timestamp(text)


def sealed_action(state=ActionState.RECEIVED):
    """A ledger row for an enrolment sealed under the protocol's TEST-ONLY key, as a phone builds it, and its
    envelope."""
    member = ApplicationMemberFactory()
    body, header = build_upload(phone_config(member), Action("enroll"))
    action = IdentityActionFactory(
        application=member.application,
        submitter=member,
        action_id=header["action_id"],
        vault_key=header["vault_key"],
        envelope_sha256=envelope_sha256(body["envelope"]),
        state=state,
    )
    return action, body["envelope"]


class TestActions:
    def test_an_action_is_sent_with_its_submitter_and_first_receipt_then_enqueued(self, vault_queues):
        action, envelope = sealed_action()

        inbox.send_action(action, envelope)

        [sent] = vault_queues.sent()
        messages.check_message("inbox", sent)
        assert sent == {
            "ver": 1,
            "type": "action",
            "action_id": action.action_id,
            "submitter_uaid": action.submitter.uaid,
            "received_at": format_timestamp(action.received_at),
            "envelope_sha256": action.envelope_sha256,
            "envelope": envelope,
        }
        action.refresh_from_db()
        assert action.state == ActionState.ENQUEUED and action.enqueued_at is not None

    def test_an_unset_inbox_is_unavailable_and_says_so(self, caplog):
        action, envelope = sealed_action()

        with caplog.at_level(logging.WARNING, logger="identity.inbox"), pytest.raises(inbox.InboxUnavailable):
            inbox.send_action(action, envelope)

        assert f"action_id={action.action_id}; the inbox URL is unset" in caplog.text
        action.refresh_from_db()
        assert action.state == ActionState.RECEIVED

    def test_a_failed_send_leaves_the_row_received(self, vault_queues):
        action, envelope = sealed_action()
        error = ClientError({"Error": {"Code": "ThrottlingException", "Message": ""}}, "SendMessage")

        with mock.patch.object(sqs, "send_to_inbox", side_effect=error), pytest.raises(inbox.InboxUnavailable):
            inbox.send_action(action, envelope)

        action.refresh_from_db()
        assert (action.state, action.enqueued_at) == (ActionState.RECEIVED, None)

    def test_a_row_the_vault_has_answered_isnt_moved_back(self, vault_queues):
        action, envelope = sealed_action(state=ActionState.PROCESSED)

        inbox.send_action(action, envelope)

        action.refresh_from_db()
        assert action.state == ActionState.PROCESSED
