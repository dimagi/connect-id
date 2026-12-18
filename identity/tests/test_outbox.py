import logging
import re
import secrets
from unittest import mock
from uuid import uuid4

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from django.core.cache import caches
from django.db import IntegrityError, InterfaceError, OperationalError, connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from identity_protocols import messages
from identity_protocols.schemas import schema

from identity import outbox, outbox_messages, services, sqs, tasks
from identity.factories import (
    ApplicationFactory,
    ApplicationMemberFactory,
    IdentityActionFactory,
    TransportKeyFactory,
)
from identity.models import (
    ActionResult,
    ActionState,
    ActionType,
    ApplicationStatus,
    CommandState,
    IdentityAction,
    TransportKey,
    VaultCommand,
    VaultState,
    WithdrawalEvent,
    WithdrawalKind,
    WithdrawalSource,
)
from identity.timestamps import format_timestamp
from users.factories import UserFactory

pytestmark = pytest.mark.django_db

PROCESSED_AT = "2027-01-15T09:12:03.120Z"
# Later moments on the vault's clock, for the order of withdrawals.
UNDONE_AT = "2027-01-15T10:00:00.000Z"
DELETED_AGAIN_AT = "2027-01-15T11:00:00.000Z"


@pytest.fixture(autouse=True)
def no_long_poll(monkeypatch):
    """moto waits out a long poll, so tests don't wait at all."""
    monkeypatch.setattr(sqs, "LONG_POLL_SECONDS", 0)


@pytest.fixture
def unapplied(caplog):
    """The reasons logged for the messages left unapplied, in order."""
    caplog.set_level(logging.WARNING, logger="connectid.security")

    def reasons():
        logged = [record.getMessage() for record in caplog.records]
        return [
            re.search(r"reason=(\S+)", line).group(1) for line in logged if "event=identity_outbox_unapplied" in line
        ]

    return reasons


def valid(message):
    """A message the vault could send: it passes identity-protocols' outbox check."""
    messages.check_message("outbox", message)
    return message


def published(vault, number=1, **changes):
    return valid(
        {
            "ver": 1,
            "type": "transport_key_published",
            "vault_id": vault.vault_id,
            "kid": f"{vault.vault_id}:t{number}",
            "alg": "RSA-OAEP-256",
            "public_key": secrets.token_urlsafe(422),
            "signature": None,
            "published_at": PROCESSED_AT,
            "command_id": str(uuid4()),
            **changes,
        }
    )


def result_of(action, status="ok", **changes):
    result = {
        "ver": 1,
        "action_id": action.action_id,
        "type": action.type,
        "vault_key": action.vault_key,
        "status": status,
        "code": None if status == "ok" else "ENTRY_WITHDRAWN",
        "processed_at": PROCESSED_AT,
    }
    if status == "ok":
        result |= {
            ActionType.ENROLL: {"model_sha256": "a" * 64, "enroll": {"hand": "left", "templates_stored": 3}},
            ActionType.VERIFY: {
                "model_sha256": "a" * 64,
                "verify": {"decision": "match", "score": 0.91, "threshold": 0.8, "pairs": [{"score": 0.91}]},
            },
            ActionType.DELETE: {"delete": {"tombstoned": True}},
        }[action.type]
    return valid({"ver": 1, "type": "action_result", "action_id": action.action_id, "result": result | changes})


def command_result(command, status="ok", result=None, processed_at=PROCESSED_AT):
    return valid(
        {
            "ver": 1,
            "type": "command_result",
            "command_id": str(command.command_id),
            "command": command.command,
            "status": status,
            "code": None if status == "ok" else "VAULT_UNKNOWN",
            "processed_at": processed_at,
            "result": result if status == "ok" else None,
        }
    )


DELETED = {"tombstoned": True, "pre_tombstoned": False}


def reinstated(vault, vault_key, undone, occurred_at=UNDONE_AT):
    return valid(
        {
            "ver": 1,
            "type": "entry_reinstated",
            "vault_id": vault.vault_id,
            "vault_key": vault_key,
            "undone": undone,
            "occurred_at": occurred_at,
        }
    )


def removed(vault):
    return valid({"ver": 1, "type": "vault_removed", "vault_id": vault.vault_id, "removed_at": PROCESSED_AT})


def drain(vault_queues, *items, queue="outbox"):
    for item in items:
        vault_queues.put(queue, item)
    task = tasks.drain_vault_outbox if queue == "outbox" else tasks.drain_vault_outbox_dlq
    return task()


@pytest.fixture
def admin_user():
    return UserFactory(is_staff=True, is_superuser=True)


@pytest.fixture
def application():
    """A newly provisioned Application, waiting for its vault's keys."""
    return ApplicationFactory()


def enqueued(application, action_type=ActionType.ENROLL, **fields):
    return IdentityActionFactory(application=application, type=action_type, **{"state": ActionState.ENQUEUED} | fields)


def admin_delete(application, admin_user, vault_key):
    return services.issue_command(
        VaultCommand(
            vault=application.vault,
            command="delete_entry",
            args={
                "vault_id": application.vault.vault_id,
                "application_id": application.application_id,
                "vault_key": vault_key,
                "reason": "consent_withdrawn",
            },
            issued_by_user=admin_user,
        )
    )


class TestDrain:
    def test_does_nothing_while_unconfigured(self, caplog):
        with caplog.at_level(logging.INFO, logger="identity.tasks"):
            assert tasks.drain_vault_outbox() is None
            assert tasks.drain_vault_outbox_dlq() is None

        assert "identity outbox drain: not configured" in caplog.text
        assert "identity outbox DLQ drain: not configured" in caplog.text

    def test_applies_and_deletes_more_than_one_batch(self, vault_queues, application):
        # One submitter, since each new user is a chance of a username collision in UserFactory.
        submitter = ApplicationMemberFactory(application=application)
        actions = [enqueued(application, submitter=submitter) for _ in range(12)]

        drained = drain(vault_queues, *(result_of(action) for action in actions))

        assert drained == outbox.Drained(applied=12, unapplied=0)
        assert vault_queues.count("outbox") == 0
        assert ActionResult.objects.count() == 12

    def test_stops_at_its_time_limit(self, vault_queues, application):
        vault_queues.put("outbox", result_of(enqueued(application)))

        assert outbox.drain(sqs.outbox(), time_limit=0) == outbox.Drained(0, 0)
        assert vault_queues.count("outbox") == 1

    def test_a_run_logs_what_it_applied_and_left(self, vault_queues, application, caplog):
        with caplog.at_level(logging.INFO, logger="identity.outbox"):
            drain(vault_queues, result_of(enqueued(application)), "not json")

        assert "identity outbox drain: applied=1 left=1" in caplog.text

    def test_the_dead_letter_queue_is_drained_the_same_way(self, vault_queues, application, caplog):
        action = enqueued(application)

        with caplog.at_level(logging.INFO, logger="identity.outbox"):
            assert drain(vault_queues, result_of(action), queue="dlq") == outbox.Drained(1, 0)

        assert vault_queues.count("dlq") == 0
        action.refresh_from_db()
        assert action.state == ActionState.PROCESSED
        assert "identity outbox DLQ drain: applied=1 left=0" in caplog.text


class TestLock:
    def test_a_run_is_skipped_while_another_holds_the_lock(self, vault_queues, application, caplog):
        caches["locks"].add("identity_drain:outbox", 1)

        with caplog.at_level(logging.INFO, logger="identity.outbox"):
            assert drain(vault_queues, result_of(enqueued(application))) is None

        assert "identity outbox drain: skipped, another run is draining it" in caplog.text
        assert not ActionResult.objects.exists()

    def test_the_outbox_and_its_dead_letter_queue_have_their_own_locks(self, vault_queues, application):
        caches["locks"].add("identity_drain:outbox", 1)

        assert drain(vault_queues, result_of(enqueued(application)), queue="dlq") == outbox.Drained(1, 0)

    def test_a_run_releases_its_lock(self, vault_queues):
        tasks.drain_vault_outbox()

        assert caches["locks"].add("identity_drain:outbox", 1)

    def test_a_run_that_raises_releases_its_lock(self, vault_queues, monkeypatch):
        monkeypatch.setattr(outbox, "drain", mock.Mock(side_effect=RuntimeError))

        with pytest.raises(RuntimeError):
            tasks.drain_vault_outbox()

        assert caches["locks"].add("identity_drain:outbox", 1)


class TestWhenPersonalIDCantWork:
    @pytest.mark.parametrize(
        "failure",
        [
            (
                ClientError({"Error": {"Code": "AccessDenied", "Message": "arn:aws:sts::000000000000:x"}}, "Receive"),
                logging.ERROR,
            ),
            (
                EndpointConnectionError(endpoint_url="https://sqs.eu-west-1.amazonaws.com/000000000000/vault-outbox"),
                logging.WARNING,
            ),
        ],
    )
    def test_an_sqs_error_on_receive_ends_the_run_naming_only_its_class_and_code(
        self, vault_queues, application, caplog, failure
    ):
        error, level = failure
        vault_queues.put("outbox", result_of(enqueued(application)))

        with (
            mock.patch.object(sqs.Queue, "receive", side_effect=error),
            mock.patch.object(outbox.sentry_sdk, "capture_exception") as captured,
            caplog.at_level(logging.INFO),
        ):
            assert tasks.drain_vault_outbox() == outbox.Drained(0, 0)

        [stopped] = [record for record in caplog.records if "drain stopped" in record.getMessage()]
        assert stopped.levelno == level
        assert f"error={type(error).__name__} code=" in stopped.getMessage()
        assert "000000000000" not in caplog.text
        assert not captured.called
        assert "event=identity_outbox_unapplied" not in caplog.text

    def test_an_sqs_error_on_delete_ends_the_run(self, vault_queues, application, monkeypatch, caplog):
        first, second = enqueued(application), enqueued(application)
        for action in (first, second):
            vault_queues.put("outbox", result_of(action))
        error = ClientError({"Error": {"Code": "ThrottlingException", "Message": "arn:aws:sqs:x"}}, "DeleteMessage")
        monkeypatch.setattr(sqs.Queue, "delete", mock.Mock(side_effect=error))

        with caplog.at_level(logging.WARNING):
            assert tasks.drain_vault_outbox() == outbox.Drained(0, 0)

        # The first was applied and stays on the queue, to be applied again as a no-op; the second waits.
        assert ActionResult.objects.count() == 1
        assert vault_queues.count("outbox") == 2
        assert "error=ClientError code=ThrottlingException" in caplog.text
        assert "arn:aws" not in caplog.text

    @pytest.mark.parametrize("error", [OperationalError, InterfaceError])
    def test_a_lost_database_connection_ends_the_run_and_marks_nothing_unapplied(
        self, vault_queues, application, caplog, error
    ):
        apply = mock.Mock(side_effect=error("server closed the connection unexpectedly"))

        with mock.patch.dict(outbox.APPLIERS, {"vault_removed": apply}), caplog.at_level(logging.WARNING):
            assert drain(vault_queues, removed(application.vault), removed(application.vault)) == outbox.Drained(0, 0)

        assert apply.call_count == 1
        assert vault_queues.count("outbox") == 2
        assert f"error={error.__name__}; the database is unavailable" in caplog.text
        assert "event=identity_outbox_unapplied" not in caplog.text
        assert "server closed" not in caplog.text

    def test_any_other_error_leaves_only_its_message_unapplied(
        self, vault_queues, application, monkeypatch, unapplied
    ):
        monkeypatch.setitem(outbox.APPLIERS, "vault_removed", mock.Mock(side_effect=RuntimeError("detail")))

        with mock.patch.object(outbox.sentry_sdk, "capture_exception") as captured:
            assert drain(vault_queues, removed(application.vault), result_of(enqueued(application))) == (
                outbox.Drained(1, 1)
            )

        assert unapplied() == ["RuntimeError"]
        assert captured.call_count == 1


class TestUnapplied:
    @pytest.mark.parametrize(
        "body, reason",
        [
            ("not json", "MESSAGE_INVALID"),
            ('{"ver": 1, "ver": 1, "type": "vault_removed"}', "MESSAGE_INVALID"),
            ('{"ver": 1, "type": "something_new"}', "MESSAGE_INVALID"),
            ('{"ver": 2, "type": "vault_removed", "vault_id": "vlt_00000000000000000000000000"}', "MESSAGE_INVALID"),
        ],
    )
    def test_a_message_that_fails_its_checks_stays(self, vault_queues, body, reason, caplog):
        with caplog.at_level(logging.WARNING, logger="connectid.security"):
            assert drain(vault_queues, body) == outbox.Drained(0, 1)

        assert vault_queues.count("outbox") == 1
        assert f"event=identity_outbox_unapplied reason={reason}" in caplog.text

    def test_a_key_naming_another_vault_stays(self, vault_queues, application, unapplied):
        message = published(application.vault)
        message["kid"] = f"{ApplicationFactory().vault.vault_id}:t1"

        assert drain(vault_queues, message) == outbox.Drained(0, 1)

        assert unapplied() == ["KID_VAULT_MISMATCH"]
        assert not TransportKey.objects.exists()

    @pytest.mark.parametrize("item", [{"score": 0.77, "note": "x\u0000"}, {"score": 0.77, "x\u0000": 1}])
    def test_a_message_holding_a_nul_character_stays_unwritten(self, vault_queues, application, unapplied, item):
        action = enqueued(application, ActionType.VERIFY)
        message = result_of(action)
        message["result"]["verify"]["pairs"].append(item)
        vault_queues.put("outbox", valid(message))

        with CaptureQueriesContext(connection) as queries:
            assert tasks.drain_vault_outbox() == outbox.Drained(0, 1)

        assert queries.captured_queries == []
        assert unapplied() == ["MESSAGE_INVALID"]
        assert not ActionResult.objects.exists()

    def test_every_outbox_type_has_an_applier(self):
        assert set(outbox.APPLIERS) == set(schema("outbox.v1")["properties"]["type"]["enum"])

    @pytest.mark.parametrize(
        "message_type, schema_name",
        [
            (outbox_messages.ActionResultMessage, "outbox-action-result.v1"),
            (outbox_messages.CommandResultMessage, "outbox-command-result.v1"),
            (outbox_messages.TransportKeyPublishedMessage, "outbox-transport-key-published.v1"),
            (outbox_messages.EntryReinstatedMessage, "outbox-entry-reinstated.v1"),
            (outbox_messages.VaultRemovedMessage, "outbox-vault-removed.v1"),
            (outbox_messages.VaultResult, "result.v1"),
        ],
    )
    def test_each_message_type_names_its_schemas_fields(self, message_type, schema_name):
        defined = schema(schema_name)

        assert message_type.__required_keys__ == set(defined["required"])
        assert message_type.__required_keys__ | message_type.__optional_keys__ == set(defined["properties"])

    def test_a_type_without_an_applier_stays(self, vault_queues, application, monkeypatch, unapplied):
        monkeypatch.delitem(outbox.APPLIERS, "vault_removed")

        assert drain(vault_queues, removed(application.vault)) == outbox.Drained(0, 1)

        assert unapplied() == ["TYPE_UNSUPPORTED"]

    def test_unknown_ids_stay_and_are_logged_with_ids_only(self, vault_queues, application, admin_user, caplog):
        action = enqueued(application, ActionType.VERIFY)
        result = result_of(action)
        command = admin_delete(application, admin_user, action.vault_key)
        answer = command_result(command, result=DELETED)
        key = published(ApplicationFactory().vault)
        IdentityAction.objects.filter(pk=action.pk).update(action_id=f"uk-1-0123456789-{uuid4()}")
        type(command).objects.filter(pk=command.pk).update(command_id=uuid4())
        type(application.vault).objects.filter(vault_id=key["vault_id"]).update(vault_id=f"vlt_{'0' * 26}")

        with caplog.at_level(logging.WARNING, logger="connectid.security"):
            assert drain(vault_queues, result, answer, key) == outbox.Drained(0, 3)

        assert vault_queues.count("outbox") == 3
        assert "reason=ACTION_UNKNOWN message_id=" in caplog.text
        assert f"action_id={result['action_id']}" in caplog.text
        assert "reason=COMMAND_UNKNOWN message_id=" in caplog.text
        assert f"command_id={answer['command_id']}" in caplog.text
        assert "reason=VAULT_UNKNOWN message_id=" in caplog.text
        assert "0.91" not in caplog.text and "tombstoned" not in caplog.text and key["public_key"] not in caplog.text

    def test_a_database_error_is_logged_by_class_only(self, vault_queues, application, monkeypatch, caplog):
        error = IntegrityError("new row violates check constraint\nDETAIL:  Failing row contains (secret)")
        monkeypatch.setitem(outbox.APPLIERS, "vault_removed", mock.Mock(side_effect=error))

        with caplog.at_level(logging.WARNING):
            assert drain(vault_queues, removed(application.vault)) == outbox.Drained(0, 1)

        assert "reason=IntegrityError" in caplog.text
        assert "secret" not in caplog.text


class TestTransportKeyPublished:
    def test_a_new_application_turns_on_when_its_keys_publish(self, vault_queues, application):
        message = published(application.vault)

        drain(vault_queues, message)

        key = TransportKey.objects.get()
        assert (key.vault, key.kid, key.public_key, key.signature) == (
            application.vault,
            message["kid"],
            message["public_key"],
            None,
        )
        application.refresh_from_db()
        application.vault.refresh_from_db()
        assert application.vault.state == VaultState.ACTIVE
        assert application.vault.activated_at is not None
        assert application.status == ApplicationStatus.ON

    def test_applied_twice_changes_nothing(self, vault_queues, application):
        message = published(application.vault)

        assert drain(vault_queues, message, message) == outbox.Drained(2, 0)

        assert TransportKey.objects.count() == 1

    def test_a_known_kid_with_another_public_key_stays(self, vault_queues, application, unapplied):
        first = published(application.vault)
        conflicting = first | {"public_key": secrets.token_urlsafe(422)}

        assert drain(vault_queues, first, conflicting) == outbox.Drained(1, 1)

        assert unapplied() == ["KEY_CONFLICT"]
        assert TransportKey.objects.get().public_key == first["public_key"]

    def test_a_replacement_waits_for_the_retirement(self, vault_queues, application, unapplied):
        TransportKeyFactory(vault=application.vault)
        replacement = published(application.vault, 2)

        assert drain(vault_queues, replacement) == outbox.Drained(0, 1)
        assert unapplied() == ["UNRETIRED_KEY_EXISTS"]

        TransportKey.objects.update(retired_at=timezone.now())
        # SQS delivers it again; the first copy is still invisible after its receive.
        assert drain(vault_queues, replacement) == outbox.Drained(1, 0)
        assert TransportKey.objects.filter(kid=replacement["kid"]).exists()

    def test_a_rotated_key_replaces_the_retired_one_on_an_active_vault(self, vault_queues, application):
        drain(vault_queues, published(application.vault))
        vault = application.vault
        vault.refresh_from_db()
        activated_at = vault.activated_at
        TransportKey.objects.update(retired_at=timezone.now())

        assert drain(vault_queues, published(vault, 2)) == outbox.Drained(1, 0)

        assert TransportKey.objects.filter(vault=vault, retired_at=None).get().kid == f"{vault.vault_id}:t2"
        vault.refresh_from_db()
        assert (vault.state, vault.activated_at) == (VaultState.ACTIVE, activated_at)

    def test_a_key_for_a_removed_vault_stays(self, vault_queues, application, unapplied):
        drain(vault_queues, removed(application.vault))

        assert drain(vault_queues, published(application.vault)) == outbox.Drained(0, 1)

        assert unapplied() == ["VAULT_REMOVED"]
        assert not TransportKey.objects.exists()

    def test_a_signature_isnt_accepted_until_its_shape_is_settled(self, vault_queues, application, unapplied):
        assert drain(vault_queues, published(application.vault, signature={"sig": "x"})) == outbox.Drained(0, 1)
        assert unapplied() == ["SIGNATURE_UNSUPPORTED"]


class TestActionResult:
    @pytest.mark.parametrize("action_type", list(ActionType))
    def test_an_ok_result_is_stored_and_moves_the_row(self, vault_queues, application, action_type):
        action = enqueued(application, action_type)
        message = result_of(action)

        drain(vault_queues, message)

        stored = ActionResult.objects.get(action=action)
        assert stored.result == message["result"]
        assert (stored.status, stored.code, stored.ver) == ("ok", None, 1)
        assert format_timestamp(stored.processed_at) == PROCESSED_AT
        action.refresh_from_db()
        assert (action.state, action.result_status, action.result_code) == (ActionState.PROCESSED, "ok", None)
        assert action.processed_at is not None

    @pytest.mark.parametrize("status", ["rejected", "error"])
    def test_a_refusal_or_error_rejects_the_row(self, vault_queues, application, status):
        action = enqueued(application)

        drain(vault_queues, result_of(action, status))

        action.refresh_from_db()
        assert (action.state, action.result_status) == (ActionState.REJECTED, status)

    def test_a_row_still_received_takes_its_result(self, vault_queues, application):
        action = enqueued(application, state=ActionState.RECEIVED)

        drain(vault_queues, result_of(action))

        action.refresh_from_db()
        assert action.state == ActionState.PROCESSED

    def test_applied_twice_changes_nothing(self, vault_queues, application):
        action = enqueued(application, ActionType.VERIFY)
        message = result_of(action)
        drain(vault_queues, message)
        action.refresh_from_db()
        before = (action.state, action.flags, action.updated_at)

        assert drain(vault_queues, message) == outbox.Drained(1, 0)

        action.refresh_from_db()
        assert (action.state, action.flags, action.updated_at) == before
        assert ActionResult.objects.filter(action=action).count() == 1

    def test_a_different_second_result_keeps_the_first_and_flags_the_row(self, vault_queues, application):
        action = enqueued(application, ActionType.VERIFY)
        first = result_of(action)
        drain(vault_queues, first, result_of(action, "rejected"))

        action.refresh_from_db()
        assert action.state == ActionState.PROCESSED
        assert action.flags == ["RESULT_CONFLICT"]
        assert ActionResult.objects.get(action=action).result == first["result"]

    def test_a_result_for_another_vault_key_stays(self, vault_queues, application, unapplied):
        action = enqueued(application)

        assert drain(vault_queues, result_of(action, vault_key=f"uk-1-0123456789-{uuid4()}")) == outbox.Drained(0, 1)
        assert unapplied() == ["RESULT_MISMATCH"]

    def test_an_existing_result_is_looked_for_under_the_ledger_rows_lock(self, vault_queues, application):
        action = enqueued(application)
        vault_queues.put("outbox", result_of(action))

        with CaptureQueriesContext(connection) as queries:
            tasks.drain_vault_outbox()

        sql = [query["sql"] for query in queries.captured_queries]
        locked = next(
            i for i, s in enumerate(sql) if s.startswith("SELECT") and 'FOR UPDATE OF "identity_identityaction"' in s
        )
        looked = next(i for i, s in enumerate(sql) if s.startswith("SELECT") and 'FROM "identity_actionresult"' in s)
        inserted = next(i for i, s in enumerate(sql) if s.startswith('INSERT INTO "identity_actionresult"'))
        assert locked < looked < inserted

    def test_a_device_delete_withdraws_its_vault_key(self, vault_queues, application):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        verify = enqueued(application, ActionType.VERIFY, vault_key=enrolment.vault_key)
        delete = enqueued(application, ActionType.DELETE, vault_key=enrolment.vault_key)

        drain(vault_queues, result_of(delete))

        event = WithdrawalEvent.objects.get()
        assert (event.kind, event.source, event.source_action, event.vault_key, event.application) == (
            WithdrawalKind.WITHDRAWN,
            WithdrawalSource.DEVICE,
            delete,
            enrolment.vault_key,
            application,
        )
        assert format_timestamp(event.occurred_at) == PROCESSED_AT
        for row in (enrolment, verify, delete):
            row.refresh_from_db()
            assert row.withdrawn_at == event.occurred_at

    def test_a_refused_delete_withdraws_nothing(self, vault_queues, application):
        delete = enqueued(application, ActionType.DELETE)

        drain(vault_queues, result_of(delete, "rejected"))

        assert not WithdrawalEvent.objects.exists()


class TestCommandResult:
    def test_an_admin_delete_withdraws_its_vault_key(self, vault_queues, application, admin_user):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        command = admin_delete(application, admin_user, enrolment.vault_key)
        answer = command_result(command, result=DELETED)

        drain(vault_queues, answer)

        command.refresh_from_db()
        assert command.state == CommandState.ACKNOWLEDGED
        assert command.result == {k: answer[k] for k in ("status", "code", "processed_at", "result")}
        event = WithdrawalEvent.objects.get()
        assert (event.source, event.source_command, event.reason) == (
            WithdrawalSource.ADMIN,
            command,
            "consent_withdrawn",
        )
        enrolment.refresh_from_db()
        assert enrolment.withdrawn_at == event.occurred_at

    def test_the_same_command_id_is_applied_once(self, vault_queues, application, admin_user):
        command = admin_delete(application, admin_user, f"uk-1-0123456789-{uuid4()}")
        answer = command_result(command, result={"tombstoned": True, "pre_tombstoned": True})

        assert drain(vault_queues, answer, answer) == outbox.Drained(2, 0)

        assert WithdrawalEvent.objects.count() == 1

    def test_a_refused_command_fails(self, vault_queues, application, admin_user):
        command = admin_delete(application, admin_user, f"uk-1-0123456789-{uuid4()}")

        drain(vault_queues, command_result(command, "rejected"))

        command.refresh_from_db()
        assert command.state == CommandState.FAILED
        assert command.result["code"] == "VAULT_UNKNOWN"
        assert not WithdrawalEvent.objects.exists()

    def test_a_second_answer_that_differs_stays(self, vault_queues, application, admin_user, unapplied):
        command = admin_delete(application, admin_user, f"uk-1-0123456789-{uuid4()}")
        first = command_result(command, result=DELETED)

        assert drain(vault_queues, first, command_result(command, "rejected")) == outbox.Drained(1, 1)

        assert unapplied() == ["COMMAND_RESULT_CONFLICT"]
        command.refresh_from_db()
        assert (command.state, command.result["result"]) == (CommandState.ACKNOWLEDGED, DELETED)

    def test_an_answer_naming_another_command_stays(self, vault_queues, application, admin_user, unapplied):
        command = admin_delete(application, admin_user, f"uk-1-0123456789-{uuid4()}")
        answer = command_result(command, result={"tombstoned": True, "pre_tombstoned": True}) | {
            "command": "create_vault"
        }
        answer["result"] = {"kid": f"{application.vault.vault_id}:t1"}

        assert drain(vault_queues, valid(answer)) == outbox.Drained(0, 1)
        assert unapplied() == ["COMMAND_MISMATCH"]


class TestEntryReinstated:
    def test_undoing_a_device_delete_clears_the_withdrawal(self, vault_queues, application):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        delete = enqueued(application, ActionType.DELETE, vault_key=enrolment.vault_key)
        drain(vault_queues, result_of(delete))
        message = reinstated(application.vault, enrolment.vault_key, delete.action_id)

        assert drain(vault_queues, message, message) == outbox.Drained(2, 0)

        event = WithdrawalEvent.objects.get(kind=WithdrawalKind.REINSTATED)
        assert (event.source, event.source_action, event.vault_key) == (
            WithdrawalSource.DEVICE,
            delete,
            enrolment.vault_key,
        )
        enrolment.refresh_from_db()
        assert enrolment.withdrawn_at is None

    def test_undoing_an_admin_delete_clears_the_withdrawal(self, vault_queues, application, admin_user):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        command = admin_delete(application, admin_user, enrolment.vault_key)
        drain(vault_queues, command_result(command, result=DELETED))

        drain(vault_queues, reinstated(application.vault, enrolment.vault_key, str(command.command_id)))

        event = WithdrawalEvent.objects.get(kind=WithdrawalKind.REINSTATED)
        assert (event.source, event.source_command) == (WithdrawalSource.ADMIN, command)
        enrolment.refresh_from_db()
        assert enrolment.withdrawn_at is None

    def test_an_unknown_or_mismatched_undo_stays(self, vault_queues, application, unapplied):
        delete = enqueued(application, ActionType.DELETE)
        unknown = reinstated(application.vault, delete.vault_key, f"uk-1-0123456789-{uuid4()}")
        mismatched = reinstated(application.vault, f"uk-1-0123456789-{uuid4()}", delete.action_id)

        assert drain(vault_queues, unknown, mismatched) == outbox.Drained(0, 2)
        assert unapplied() == ["UNDONE_UNKNOWN", "VAULT_KEY_MISMATCH"]


def device_delete(application, enrolment):
    """A device delete of the enrolment's vault key: its ledger row, the vault's result at PROCESSED_AT, and the
    undone ID an undo of it names."""
    delete = enqueued(application, ActionType.DELETE, vault_key=enrolment.vault_key)
    return result_of(delete), delete.action_id


def an_admin_delete(application, enrolment, admin_user):
    """An admin delete of the enrolment's vault key: the vault's answer at PROCESSED_AT, and its undone ID."""
    command = admin_delete(application, admin_user, enrolment.vault_key)
    return command_result(command, result=DELETED), str(command.command_id)


class TestWithdrawalOrder:
    """The vault's clock decides a vault key's withdrawal, whatever order its messages arrive in: every event is
    recorded, the newest decides, and a withdrawal wins a tie."""

    @staticmethod
    def kinds():
        return list(WithdrawalEvent.objects.order_by("occurred_at", "kind").values_list("kind", flat=True))

    @staticmethod
    def withdrawn_at(enrolment):
        enrolment.refresh_from_db()
        return enrolment.withdrawn_at and format_timestamp(enrolment.withdrawn_at)

    @pytest.mark.parametrize("delete", [device_delete, an_admin_delete])
    def test_a_delete_answered_after_its_undo_is_recorded_and_withdraws_nothing(
        self, vault_queues, application, admin_user, delete
    ):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        args = (application, enrolment, admin_user) if delete is an_admin_delete else (application, enrolment)
        answer, undone = delete(*args)

        assert drain(vault_queues, reinstated(application.vault, enrolment.vault_key, undone)) == outbox.Drained(1, 0)
        assert drain(vault_queues, answer) == outbox.Drained(1, 0)

        assert self.kinds() == [WithdrawalKind.WITHDRAWN, WithdrawalKind.REINSTATED]
        assert self.withdrawn_at(enrolment) is None

    def test_a_delete_answered_after_its_undo_still_records_its_result(self, vault_queues, application):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        answer, undone = device_delete(application, enrolment)

        drain(vault_queues, reinstated(application.vault, enrolment.vault_key, undone), answer)

        action = IdentityAction.objects.get(action_id=undone)
        assert action.state == ActionState.PROCESSED
        assert ActionResult.objects.filter(action=action).exists()

    def deleted_undone_deleted_again(self, application, admin_user, *, deleted_again_at=DELETED_AGAIN_AT):
        """A device delete at PROCESSED_AT, its undo at UNDONE_AT, and an admin delete at `deleted_again_at`."""
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        first, undone = device_delete(application, enrolment)
        command = admin_delete(application, admin_user, enrolment.vault_key)
        again = command_result(command, result=DELETED, processed_at=deleted_again_at)
        undo = reinstated(application.vault, enrolment.vault_key, undone)
        return enrolment, first, undo, again

    def test_events_in_order_end_on_the_newest(self, vault_queues, application, admin_user):
        enrolment, first, undo, again = self.deleted_undone_deleted_again(application, admin_user)

        for message in (first, undo, again):
            drain(vault_queues, message)

        assert self.kinds() == [WithdrawalKind.WITHDRAWN, WithdrawalKind.REINSTATED, WithdrawalKind.WITHDRAWN]
        assert self.withdrawn_at(enrolment) == DELETED_AGAIN_AT

    @pytest.mark.parametrize("order", [(0, 2, 1), (2, 1, 0), (1, 0, 2), (2, 0, 1)])
    def test_events_in_any_order_end_as_they_do_in_order(self, vault_queues, application, admin_user, order):
        """Whatever order the three arrive in, the key ends withdrawn from the second delete."""
        enrolment, *messages = self.deleted_undone_deleted_again(application, admin_user)

        for index in order:
            drain(vault_queues, messages[index])

        assert self.kinds() == [WithdrawalKind.WITHDRAWN, WithdrawalKind.REINSTATED, WithdrawalKind.WITHDRAWN]
        assert self.withdrawn_at(enrolment) == DELETED_AGAIN_AT

    def test_an_undo_arriving_after_a_newer_delete_leaves_the_key_withdrawn_from_that_delete(
        self, vault_queues, application, admin_user
    ):
        enrolment, first, undo, again = self.deleted_undone_deleted_again(application, admin_user)
        drain(vault_queues, first, again)
        assert self.withdrawn_at(enrolment) == PROCESSED_AT

        # The undo of the first delete happened before the second, but arrives after it.
        assert drain(vault_queues, undo) == outbox.Drained(1, 0)

        assert self.withdrawn_at(enrolment) == DELETED_AGAIN_AT

    @pytest.mark.parametrize("undo_first", [True, False], ids=["undo first", "delete first"])
    def test_a_delete_at_the_same_moment_as_an_undo_wins(self, vault_queues, application, admin_user, undo_first):
        enrolment, first, undo, again = self.deleted_undone_deleted_again(
            application, admin_user, deleted_again_at=UNDONE_AT
        )
        drain(vault_queues, first)

        for message in (undo, again) if undo_first else (again, undo):
            drain(vault_queues, message)

        assert self.withdrawn_at(enrolment) == UNDONE_AT

    def test_a_repeated_message_records_its_event_once(self, vault_queues, application):
        enrolment = enqueued(application, state=ActionState.PROCESSED)
        answer, undone = device_delete(application, enrolment)
        undo = reinstated(application.vault, enrolment.vault_key, undone)

        drain(vault_queues, answer, undo, answer, undo)

        assert self.kinds() == [WithdrawalKind.WITHDRAWN, WithdrawalKind.REINSTATED]
        assert self.withdrawn_at(enrolment) is None


class TestVaultRemoved:
    def test_marks_the_vault_removed_once(self, vault_queues, application):
        message = removed(application.vault)

        assert drain(vault_queues, message, message) == outbox.Drained(2, 0)

        application.vault.refresh_from_db()
        assert application.vault.state == VaultState.REMOVED
        assert format_timestamp(application.vault.removed_at) == PROCESSED_AT
