"""POST identity/actions/, signed in through the real authenticators, with uploads built as the scripted
phone builds them, sealed under identity-protocols' TEST-ONLY transport key. An upload with a header no phone could
seal is forged: PersonalID never opens an envelope, so only its header matters here."""

import json
import logging
import os
import uuid
from datetime import timedelta
from unittest import mock

import pytest
import sentry_sdk
from botocore.exceptions import ClientError
from django.db import connection
from django.http import HttpRequest
from django.urls import reverse
from django.utils import timezone
from identity_protocols import messages
from identity_protocols.encoding import b64url_decode, b64url_encode, dumps_compact
from identity_protocols.envelope import envelope_sha256
from identity_protocols.errors import Code, ProtocolError
from identity_protocols.resources import limits
from rest_framework.test import APIClient

from identity import inbox, loop, services, sqs, submissions
from identity.factories import ApplicationMemberFactory
from identity.models import (
    ActionMetadata,
    ActionState,
    ApplicationStatus,
    IdentityAction,
    IdentitySlug,
    SubmissionRejection,
    TransportKey,
    VaultState,
)
from identity.refusals import FLAGGED, HTTP_STATUS, Refusal, SubmissionCode
from identity.tests.conftest import basic, bearer, member_of, phone_config, sent_on_commit
from identity.throttles import IdentityActionsThrottle
from identity.timestamps import format_timestamp, parse_timestamp
from scripts.identity_phone import Action, build_upload

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("identity_switched_on")]

URL = reverse("identity_actions")
UNKNOWN_KID = "vlt_" + "0" * 26 + ":t1"


@pytest.fixture
def member():
    return member_of()


def upload(member, action_type="enroll", document=None):
    """A phone's upload, sealed as the scripted phone seals it: the request body and the envelope's header.
    `document` adds fields to the metadata document."""
    return build_upload(phone_config(member), Action(action_type, document=document))


def forged_upload(member, action_type="enroll", *, header=(), context=()):
    """An upload whose header no phone could seal: a sealed upload's, changed by `header` and its `context` (None
    removes a key), over random envelope parts."""
    body, built = upload(member, action_type)
    built = built | dict(header)
    if context:
        changed_context = built["context"] | dict(context)
        built["context"] = {name: value for name, value in changed_context.items() if value is not None}
    body["envelope"] = forged_envelope(built)
    return body, built


def forged_envelope(header):
    """A compact JWE with this protected header and random parts."""
    parts = [dumps_compact(header).encode("ascii"), os.urandom(384), os.urandom(12), b"ciphertext", os.urandom(16)]
    return ".".join(b64url_encode(part) for part in parts)


def submit(member, body, **extra):
    """POST the body as `member`, with PersonalID's Basic password: a dict as JSON, or a string as it is. What it
    queues on commit runs as it ends."""
    data = body if isinstance(body, str) else json.dumps(body)
    with sent_on_commit():
        return basic(member.user).post(URL, data, content_type="application/json", **extra)


def refused_with(response, code):
    assert (response.status_code, response.json()) == (HTTP_STATUS[code], {"error_code": code})
    rejection = SubmissionRejection.objects.get()
    assert (rejection.code, rejection.flagged) == (code, code in FLAGGED)
    assert not IdentityAction.objects.filter(state=ActionState.ENQUEUED).exists()
    return rejection


class TestAccepted:
    def test_an_enrolment_is_recorded_then_sent_to_the_vault(self, member, vault_queues):
        body, header = upload(member)

        response = submit(member, body)

        assert response.status_code == 202
        action = IdentityAction.objects.get()
        assert response.json() == {
            "action_id": header["action_id"],
            "received_at": format_timestamp(action.received_at),
        }
        assert (action.state, action.submitter, action.vault_key, action.kid) == (
            ActionState.ENQUEUED,
            member,
            header["vault_key"],
            header["kid"],
        )
        assert action.envelope_sha256 == envelope_sha256(body["envelope"])
        assert action.device_created_at == parse_timestamp(header["context"]["created_at"])
        assert ActionMetadata.objects.get(action=action).text == b64url_decode(body["metadata"]).decode()
        assert IdentitySlug.objects.filter(action=action).count() == 2
        [sent] = vault_queues.sent()
        messages.check_message("inbox", sent)
        assert (sent["type"], sent["submitter_uaid"], sent["envelope"]) == ("action", member.uaid, body["envelope"])

    @pytest.mark.parametrize("action_type", ["verify", "delete"])
    def test_a_verify_or_delete_is_accepted(self, member, vault_queues, action_type):
        body, _ = upload(member, action_type)

        assert submit(member, body).status_code == 202

        assert IdentityAction.objects.get().state == ActionState.ENQUEUED
        assert ActionMetadata.objects.exists() == (action_type == "verify")

    def test_a_draining_application_still_takes_uploads(self, vault_queues):
        member = member_of(ApplicationStatus.DRAINING)

        assert submit(member, upload(member)[0]).status_code == 202

    @pytest.mark.parametrize("days, status", [(13, 202), (15, 403)])
    def test_a_revoked_member_can_upload_for_14_days(self, vault_queues, days, status):
        member = member_of(revoked_at=timezone.now() - timedelta(days=days))

        assert submit(member, upload(member)[0]).status_code == status

    def test_a_key_due_to_retire_after_receipt_is_still_known(self, member, vault_queues):
        TransportKey.objects.update(retired_at=timezone.now() + timedelta(minutes=5))

        assert submit(member, upload(member)[0]).status_code == 202

    def test_logs_one_line_without_the_envelope(self, member, vault_queues, caplog):
        body, header = upload(member)

        with caplog.at_level(logging.INFO, logger="identity.submissions"):
            submit(member, body)

        [line] = [record.getMessage() for record in caplog.records if record.name == "identity.submissions"]
        assert line.startswith(f"identity submission: outcome=accepted action_id={header['action_id']} type=enroll")
        assert body["envelope"][:40] not in caplog.text and body["metadata"][:40] not in caplog.text

    def test_no_answer_says_anything_about_processing(self, member, vault_queues):
        body, _ = upload(member)

        first, again = submit(member, body), submit(member, body)

        assert set(first.json()) == {"action_id", "received_at"}
        assert set(again.json()) == {"action_id", "code", "received_at"}


def nothing_written():
    return not SubmissionRejection.objects.exists() and not IdentityAction.objects.exists()


class TestAuthentication:
    def test_no_credentials_are_refused_without_the_body_being_read(self, monkeypatch):
        """With Basic only, no authenticator reads the body, as django-oauth-toolkit's does."""
        reads = []
        read = HttpRequest.read
        monkeypatch.setattr(HttpRequest, "read", lambda request, *args: reads.append(args) or read(request, *args))

        response = APIClient().post(URL, "{not json", content_type="application/json")

        assert (response.status_code, reads) == (401, [])
        assert nothing_written()

    @pytest.mark.parametrize("account", [{"is_locked": True}, {"is_active": False}])
    def test_a_locked_or_inactive_account_is_refused_before_anything_is_written(self, member, account):
        type(member.user).objects.filter(pk=member.user.pk).update(**account)
        member.user.refresh_from_db()

        assert submit(member, upload(member)[0]).status_code == 401
        assert nothing_written()

    def test_a_valid_bearer_token_is_refused_before_anything_is_written(self, member):
        """The identity endpoints take PersonalID's Basic password only."""
        response = bearer(member.user).post(URL, json.dumps(upload(member)[0]), content_type="application/json")

        assert response.status_code == 401
        assert nothing_written()

    def test_has_its_own_throttle_scope(self, member, vault_queues, monkeypatch):
        monkeypatch.setattr(IdentityActionsThrottle, "THROTTLE_RATES", {"identity_actions": "1/hour"})

        assert [submit(member, upload(member)[0]).status_code for _ in range(2)] == [202, 429]


# The submission's checks in order: a case for each one's refusals. Each is (how its upload is built, that
# builder's arguments, the body's changes, code).
STEPS = {
    "body: not one JSON object": (upload, {}, "not json", Code.ENVELOPE_MALFORMED),
    "body: an unknown key": (upload, {}, {"other": "x"}, Code.ENVELOPE_MALFORMED),
    "body: no envelope": (upload, {}, {"envelope": None}, Code.ENVELOPE_MALFORMED),
    "envelope: over 192 KiB": (
        upload,
        {},
        {"envelope": "e" * (limits()["envelope_max_chars"] + 1)},
        Code.ENVELOPE_TOO_LARGE,
    ),
    "header: not a JWE": (upload, {}, {"envelope": "not.a.jwe"}, Code.ENVELOPE_MALFORMED),
    "header: an unlisted parameter": (forged_upload, {"header": {"zip": "DEF"}}, {}, Code.ENVELOPE_MALFORMED),
    "header: a later version": (forged_upload, {"header": {"ver": 2}}, {}, Code.UNSUPPORTED_VERSION),
    "header: an unknown type": (forged_upload, {"header": {"type": "enrol"}}, {}, Code.UNSUPPORTED_TYPE),
    "header: attachments": (forged_upload, {"header": {"attachments": ["x"]}}, {}, Code.ATTACHMENTS_NOT_SUPPORTED),
    "membership: an unknown application": (
        forged_upload,
        {"header": {"application_id": "app_" + "0" * 26}},
        {},
        SubmissionCode.APPLICATION_UNAVAILABLE,
    ),
    "IDs: a malformed ID": (forged_upload, {"header": {"action_id": "uk-1-x"}}, {}, Code.ID_MALFORMED),
    "IDs: an unknown scheme": (forged_upload, {"header": {"action_id": "pds-1-abc"}}, {}, Code.ID_SCHEME_UNKNOWN),
    "context: a bad case ID": (forged_upload, {"context": {"case_id": "has space"}}, {}, Code.CONTEXT_INVALID),
    "context: a date that doesn't exist": (
        forged_upload,
        {"context": {"created_at": "2027-02-30T08:00:00.000Z"}},
        {},
        Code.CONTEXT_INVALID,
    ),
    "context: an enrolment without its consent_ref": (
        forged_upload,
        {"context": {"consent_ref": None}},
        {},
        Code.CONSENT_REF_INVALID,
    ),
    "transport key: an unknown key": (forged_upload, {"header": {"kid": UNKNOWN_KID}}, {}, SubmissionCode.KEY_UNKNOWN),
    "metadata: an unknown field": (upload, {"document": {"extra": 1}}, {}, Code.META_INVALID),
    "metadata: over 16 KiB": (upload, {"document": {"pad": "x" * 17000}}, {}, Code.META_TOO_LARGE),
    "metadata: none": (upload, {}, {"metadata": None}, Code.META_MISSING),
    "metadata: not base64url": (upload, {}, {"metadata": "not base64url!"}, Code.META_INVALID),
    "metadata: not ASCII": (upload, {}, {"metadata": b64url_encode('{"ver":"é"}'.encode())}, Code.META_INVALID),
    "metadata: base64url of no whole byte": (upload, {}, {"metadata": "AAAAA"}, Code.META_INVALID),
    "metadata: base64url that isn't canonical": (upload, {}, {"metadata": "QR"}, Code.META_INVALID),
    "metadata: another digest": (forged_upload, {"header": {"meta_sha256": "0" * 64}}, {}, Code.META_MISMATCH),
}


def changed(body, changes):
    if not isinstance(changes, dict):
        return changes
    body = {**body, **changes}
    return {name: value for name, value in body.items() if value is not None}


class TestRefusals:
    @pytest.mark.parametrize("case", STEPS.values(), ids=STEPS.keys())
    def test_each_step_refuses_with_its_code(self, member, vault_queues, case):
        build, options, changes, code = case
        body, _ = build(member, **options)

        refused_with(submit(member, changed(body, changes)), code)

    def test_a_declared_length_over_2_mib_is_refused_before_the_body_is_read(self, member, monkeypatch):
        reads = []
        read = HttpRequest.read
        monkeypatch.setattr(HttpRequest, "read", lambda request, *args: reads.append(args) or read(request, *args))
        too_long = str(limits()["request_max_bytes"] + 1)

        refused_with(submit(member, upload(member)[0], CONTENT_LENGTH=too_long), SubmissionCode.REQUEST_TOO_LARGE)

        assert reads == []

    @pytest.mark.parametrize("declared", ["many", "-1", "1.5"])
    def test_a_declared_length_that_isnt_a_whole_number_is_refused_before_the_body_is_read(
        self, member, monkeypatch, declared
    ):
        reads = []
        read = HttpRequest.read
        monkeypatch.setattr(HttpRequest, "read", lambda request, *args: reads.append(args) or read(request, *args))

        refused_with(submit(member, upload(member)[0], CONTENT_LENGTH=declared), Code.ENVELOPE_MALFORMED)

        assert reads == []

    def test_metadata_is_refused_on_a_delete(self, member):
        body, _ = upload(member, "delete")

        refused_with(submit(member, {**body, "metadata": b64url_encode(b'{"ver":1}')}), Code.META_INVALID)

    @pytest.mark.parametrize(
        "status, vault_state",
        [
            (ApplicationStatus.PROVISIONING, VaultState.ACTIVE),
            (ApplicationStatus.OFF, VaultState.ACTIVE),
            (ApplicationStatus.ON, VaultState.REMOVED),
        ],
    )
    def test_an_application_provisioning_off_or_with_its_vault_removed_is_unavailable(
        self, member, status, vault_state
    ):
        member.application.status = status
        member.application.save(update_fields=["status"])
        member.application.vault.state = vault_state
        member.application.vault.save(update_fields=["state"])

        refused_with(submit(member, upload(member)[0]), SubmissionCode.APPLICATION_UNAVAILABLE)

    def test_a_non_member_is_unavailable(self, member):
        stranger = ApplicationMemberFactory()
        body, _ = upload(member)

        refused_with(submit(stranger, body), SubmissionCode.APPLICATION_UNAVAILABLE)

    def test_a_key_retired_before_receipt_is_unknown(self, member):
        TransportKey.objects.update(retired_at=timezone.now() - timedelta(minutes=1))

        refused_with(submit(member, upload(member)[0]), SubmissionCode.KEY_UNKNOWN)

    def test_another_vaults_key_is_unknown(self, member):
        other = member_of()

        body, _ = forged_upload(member, header={"kid": f"{other.application.vault.vault_id}:t1"})

        refused_with(submit(member, body), SubmissionCode.KEY_UNKNOWN)

    def test_an_action_whose_inbox_message_the_vault_would_refuse_is_never_recorded(self, member, vault_queues):
        with mock.patch.object(inbox, "check", side_effect=ProtocolError(Code.MESSAGE_INVALID)):
            refused_with(submit(member, upload(member)[0]), Code.ENVELOPE_MALFORMED)

        assert not IdentityAction.objects.exists() and vault_queues.sent() == []

    def test_a_refusal_keeps_only_what_passes_the_loops_first_step(self, member):
        body, header = forged_upload(member, header={"kid": UNKNOWN_KID})

        rejection = refused_with(submit(member, body), SubmissionCode.KEY_UNKNOWN)

        assert (rejection.claimed_action_id, rejection.claimed_vault_key, rejection.type) == (
            header["action_id"],
            header["vault_key"],
            "enroll",
        )
        assert (rejection.application, rejection.envelope_sha256) == (
            member.application,
            envelope_sha256(body["envelope"]),
        )

    def test_a_refusal_logs_its_code(self, member, caplog):
        body, header = forged_upload(member, header={"kid": UNKNOWN_KID})

        with caplog.at_level(logging.INFO, logger="identity.submissions"):
            submit(member, body)

        assert f"outcome=KEY_UNKNOWN action_id={header['action_id']}" in caplog.text

    def test_a_code_that_isnt_a_submission_code_is_refused_before_anything_is_written(self):
        with pytest.raises(ValueError, match="not a submission code"):
            Refusal("KEY_UNKOWN")


class TestFlagged:
    def test_another_members_uaid_is_refused_and_flagged_to_the_vault(self, member, vault_queues, caplog):
        other = ApplicationMemberFactory(application=member.application)
        body, header = forged_upload(member, header={"action_id": f"uk-1-{other.uaid}-{uuid.uuid4()}"})

        with caplog.at_level(logging.WARNING, logger="connectid.security"):
            rejection = refused_with(submit(member, body), Code.ID_NOT_OWNED)

        [notice] = vault_queues.sent()
        assert (notice["type"], notice["code"], notice["action_id"]) == ("flag", "ID_NOT_OWNED", header["action_id"])
        rejection.refresh_from_db()
        assert (str(rejection.flag_id), rejection.flag_sent_at is not None) == (notice["flag_id"], True)
        assert "event=identity_submission_flagged" in caplog.text and "reason=ID_NOT_OWNED" in caplog.text

    def test_metadata_of_another_digest_is_flagged_to_the_vault(self, member, vault_queues):
        body, _ = forged_upload(member, header={"meta_sha256": "0" * 64})

        refused_with(submit(member, body), Code.META_MISMATCH)

        assert [notice["code"] for notice in vault_queues.sent()] == ["META_MISMATCH"]

    def test_a_notice_the_vault_would_refuse_leaves_the_refusal_flagged(self, member, vault_queues, caplog):
        body, _ = forged_upload(member, header={"meta_sha256": "0" * 64})
        refused = services.IdentityChangeRefused("MESSAGE_INVALID")

        with (
            mock.patch.object(services, "queue_flag_notice", side_effect=refused),
            caplog.at_level(logging.ERROR, logger="identity.submissions"),
        ):
            rejection = refused_with(submit(member, body), Code.META_MISMATCH)

        assert (rejection.flagged, rejection.flag_id) == (True, None)
        assert f"identity flag notice not queued: rejection={rejection.pk} code=MESSAGE_INVALID" in caplog.text
        assert vault_queues.sent() == []

    def test_an_unflagged_refusal_sends_no_notice(self, member, vault_queues):
        refused_with(submit(member, forged_upload(member, header={"kid": UNKNOWN_KID})[0]), SubmissionCode.KEY_UNKNOWN)

        assert vault_queues.sent() == []


class TestCollisions:
    def test_a_collision_flags_both_in_the_one_refusal(self, member, vault_queues):
        first, earlier_header = upload(member)
        submit(member, first)
        vault_queues.sent()
        other = ApplicationMemberFactory(application=member.application)
        same_uuid = earlier_header["action_id"][-36:]
        body, _ = forged_upload(other, header={"action_id": f"uk-1-{other.uaid}-{same_uuid}"})

        response = submit(other, body)

        assert (response.status_code, response.json()) == (409, {"error_code": "ID_COLLISION"})
        earlier = IdentityAction.objects.get()
        assert earlier.flags == ["ID_COLLISION"]
        rejection = SubmissionRejection.objects.get()
        assert (rejection.flagged, rejection.related_action, rejection.related_action_full_id) == (
            True,
            earlier,
            earlier.action_id,
        )
        [notice] = vault_queues.sent()
        assert (notice["code"], notice["related_action_id"]) == ("ID_COLLISION", earlier.action_id)

    def test_a_refusal_is_written_whole_or_not_at_all(self, member, vault_queues):
        first, earlier_header = upload(member)
        submit(member, first)
        other = ApplicationMemberFactory(application=member.application)
        same_uuid = earlier_header["action_id"][-36:]
        body, _ = forged_upload(other, header={"action_id": f"uk-1-{other.uaid}-{same_uuid}"})

        with (
            mock.patch.object(services, "queue_flag_notice", side_effect=RuntimeError("a bug")),
            pytest.raises(RuntimeError),
        ):
            submit(other, body)

        assert IdentityAction.objects.get().flags == []
        assert not SubmissionRejection.objects.exists()

    def test_an_identical_upload_recorded_meanwhile_is_a_replay_not_a_collision(self, member, vault_queues):
        """Two identical uploads in flight together: the second's replay check ran before the first was recorded."""
        body, header = upload(member)
        submit(member, body)
        vault_queues.sent()

        with mock.patch.object(loop, "find_replay", return_value=None):
            response = submit(member, body)

        assert (response.status_code, response.json()["code"]) == (200, "DUPLICATE")
        assert IdentityAction.objects.get().flags == []
        assert not SubmissionRejection.objects.exists() and vault_queues.sent() == []


class TestReplaysAndRetries:
    @pytest.mark.parametrize("state", [ActionState.ENQUEUED, ActionState.PROCESSED, ActionState.REJECTED])
    def test_a_replay_once_enqueued_is_duplicate_and_isnt_resent(self, member, vault_queues, caplog, state):
        body, header = upload(member)
        submit(member, body)
        vault_queues.sent()
        IdentityAction.objects.update(state=state)
        action = IdentityAction.objects.get()

        with caplog.at_level(logging.INFO, logger="identity.submissions"):
            response = submit(member, body)

        assert (response.status_code, response.json()) == (
            200,
            {
                "action_id": header["action_id"],
                "code": "DUPLICATE",
                "received_at": format_timestamp(action.received_at),
            },
        )
        assert vault_queues.sent() == []
        assert f"outcome=DUPLICATE action_id={header['action_id']}" in caplog.text

    def test_a_replay_is_judged_as_of_its_first_receipt(self, member, vault_queues):
        body, _ = upload(member)
        submit(member, body)
        member.application.status = ApplicationStatus.OFF
        member.application.save(update_fields=["status"])

        assert submit(member, body).json()["code"] == "DUPLICATE"

    def test_a_failed_send_answers_503_and_the_retry_reaches_the_vault(self, member, vault_queues):
        body, _ = upload(member)
        error = ClientError({"Error": {"Code": "ThrottlingException", "Message": ""}}, "SendMessage")
        with mock.patch.object(sqs, "send_to_inbox", side_effect=error):
            failed = submit(member, body)
        action = IdentityAction.objects.get()

        retried = submit(member, body)

        assert (failed.status_code, failed["Retry-After"], failed.json()) == (
            503,
            "60",
            {"error_code": "VAULT_UNAVAILABLE"},
        )
        assert retried.status_code == 202
        assert retried.json()["received_at"] == format_timestamp(action.received_at)
        [sent] = vault_queues.sent()
        assert sent["received_at"] == format_timestamp(action.received_at)
        action.refresh_from_db()
        assert action.state == ActionState.ENQUEUED

    def test_with_the_inbox_unset_the_row_waits_received(self, member):
        response = submit(member, upload(member)[0])

        assert (response.status_code, response.json()) == (503, {"error_code": "VAULT_UNAVAILABLE"})
        assert IdentityAction.objects.get().state == ActionState.RECEIVED


class TestNothingKept:
    def test_no_envelope_bytes_in_the_database(self, member, vault_queues):
        """The envelope is searched for in every text and JSON column, after an accepted upload, a replay
        and a refusal."""
        body, _ = upload(member)
        submit(member, body)
        submit(member, body)
        submit(member, forged_upload(member, header={"kid": UNKNOWN_KID})[0])
        ciphertext = body["envelope"].split(".")[3][:64]

        assert columns_holding(ciphertext) == []

    def test_an_error_in_a_step_reaches_sentry_without_the_envelope(self, member, sentry_events):
        body, _ = upload(member)
        with mock.patch.object(submissions, "check_context", side_effect=RuntimeError("a bug")):
            try:
                submit(member, body)
            except RuntimeError as error:
                sentry_sdk.capture_exception(error)

        [event] = sentry_events
        frames = [frame for value in event["exception"]["values"] for frame in value["stacktrace"]["frames"]]
        assert any(frame.get("module") == "identity.submissions" for frame in frames)
        assert all("vars" not in frame for frame in frames)
        assert body["envelope"][:40] not in json.dumps(event)


def columns_holding(text):
    """Every text or JSON column, in every table, that holds `text`."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public' "
            "AND data_type IN ('text', 'character varying', 'json', 'jsonb')"
        )
        columns = cursor.fetchall()
        found = []
        for table, column in columns:
            cursor.execute(f'SELECT 1 FROM "{table}" WHERE "{column}"::text LIKE %s LIMIT 1', [f"%{text}%"])
            if cursor.fetchone():
                found.append((table, column))
    return found


def test_every_code_personalid_raises_has_a_status():
    assert set(SubmissionCode) <= set(HTTP_STATUS)
