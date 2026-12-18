import json
import logging
from html.parser import HTMLParser
from unittest import mock

import pytest
from django.contrib import admin
from django.contrib.admin.models import LogEntry
from django.urls import reverse
from kombu.exceptions import OperationalError as KombuOperationalError

from identity import services, tasks
from identity.factories import ApplicationFactory, ApplicationMemberFactory, IdentityActionFactory, VaultFactory
from identity.models import (
    ActionType,
    Application,
    ApplicationMember,
    ApplicationStatus,
    IdentityAction,
    Vault,
    VaultCommand,
    VaultState,
)
from users.factories import UserFactory

pytestmark = pytest.mark.django_db

MODEL_BACKEND = "django.contrib.auth.backends.ModelBackend"
VAULT_KEY = "uk-1-0123456789-1b4e28ba-2fa1-41d2-883f-0016d3cca427"


@pytest.fixture
def admin_user():
    return UserFactory(is_staff=True, is_superuser=True)


@pytest.fixture
def su_client(client, admin_user):
    client.force_login(admin_user, backend=MODEL_BACKEND)
    return client


def changelist(model):
    return reverse(f"admin:identity_{model._meta.model_name}_changelist")


def run_action(su_client, action, rows, **data):
    """POST an admin action on these rows, all of one model, as the changelist's form does."""
    return su_client.post(
        changelist(type(rows[0])),
        {"action": action, "_selected_action": [row.pk for row in rows], **data},
        follow=False,
    )


class _HiddenInputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("type") == "hidden":
            self.fields.append((attrs["name"], attrs.get("value", "")))


def posted_back(response, **more):
    """What a browser posts from an action page: its hidden inputs, then `more`."""
    parser = _HiddenInputs()
    parser.feed(response.content.decode())
    data = {}
    for name, value in [*parser.fields, *more.items()]:
        data.setdefault(name, []).append(value)
    return data


def page_messages(response):
    return [str(message) for message in response.wsgi_request._messages]


class TestApplicationStatus:
    def test_the_form_then_the_change(self, su_client, admin_user, caplog, committed):
        application = ApplicationFactory(status=ApplicationStatus.ON)

        form = run_action(su_client, "set_status", [application])
        assert form.status_code == 200
        assert b"Set the status" in form.content

        with committed(), caplog.at_level(logging.INFO, logger="connectid.security"):
            done = run_action(
                su_client,
                "set_status",
                [application],
                apply="1",
                status="draining",
                reason="removal_runbook",
                note="ends Friday",
            )

        assert done.status_code == 302
        application.refresh_from_db()
        assert application.status == ApplicationStatus.DRAINING
        entry = LogEntry.objects.get(object_id=str(application.pk))
        assert entry.user == admin_user and "draining (removal_runbook). ends Friday" in entry.change_message
        assert "event=identity_admin_action action=set_application_status" in caplog.text
        assert "ends Friday" not in caplog.text

    def test_a_reason_must_be_a_code(self, su_client):
        application = ApplicationFactory(status=ApplicationStatus.ON)

        response = run_action(
            su_client, "set_status", [application], apply="1", status="off", reason="Because I said so"
        )

        assert response.status_code == 200
        assert response.context["form"].errors["reason"] == ["Use a short code: lowercase letters, digits and _.-"]
        application.refresh_from_db()
        assert application.status == ApplicationStatus.ON

    def test_a_refusal_is_reported(self, su_client):
        application = ApplicationFactory()

        response = run_action(su_client, "set_status", [application], apply="1", status="on", reason="early")

        assert response.status_code == 302
        assert any("APPLICATION_PROVISIONING" in message for message in page_messages(response))


class TestDeleteByVaultKey:
    def test_confirms_with_the_enrolment_then_sends(self, su_client, caplog, committed):
        enrolment = IdentityActionFactory(type=ActionType.ENROLL)
        application = enrolment.application
        fields = {"vault_key": enrolment.vault_key, "reason": "consent_withdrawn", "note": ""}

        confirm = run_action(su_client, "delete_by_vault_key", [application], apply="1", **fields)
        assert confirm.status_code == 200
        assert ("Its enrolment", enrolment) in confirm.context["confirmation"]
        assert not VaultCommand.objects.exists()

        with committed(), caplog.at_level(logging.INFO, logger="connectid.security"):
            done = run_action(su_client, "delete_by_vault_key", [application], apply="1", confirm="1", **fields)

        assert done.status_code == 302
        assert caplog.text.count("event=identity_admin_action action=delete_entry") == 1
        command = VaultCommand.objects.get()
        assert page_messages(done) == [f"Queued delete_entry {command.command_id}."]
        assert (command.command, command.args["vault_key"], command.args["reason"]) == (
            "delete_entry",
            enrolment.vault_key,
            "consent_withdrawn",
        )

    def test_a_key_the_application_cant_use_is_refused_with_its_code(self, su_client):
        application = ApplicationFactory()

        response = run_action(
            su_client, "delete_by_vault_key", [application], apply="1", vault_key="uk-1-x", reason="other"
        )

        assert "ID_MALFORMED: not a vault key for this Application." in response.context["form"].errors["vault_key"]

    def test_a_refusal_is_reported(self, su_client):
        application = ApplicationFactory()
        fields = {"vault_key": VAULT_KEY, "reason": "consent_withdrawn", "note": ""}

        with mock.patch.object(services, "delete_entry", side_effect=services.IdentityChangeRefused("ARGS_INVALID")):
            response = run_action(su_client, "delete_by_vault_key", [application], apply="1", confirm="1", **fields)

        assert response.status_code == 302
        assert page_messages(response) == [f"{application}: not changed (ARGS_INVALID)."]
        assert not LogEntry.objects.exists()

    def test_one_application_at_a_time(self, su_client):
        response = run_action(su_client, "delete_by_vault_key", [ApplicationFactory(), ApplicationFactory()])

        assert response.status_code == 302
        assert any("Select one" in message for message in page_messages(response))


class TestDeleteUnderAConsentReference:
    def test_one_delete_per_enrolled_vault_key(self, su_client):
        application = ApplicationFactory()
        first = IdentityActionFactory(application=application, consent_ref="palm-consent-v2")
        second = IdentityActionFactory(application=application, consent_ref="palm-consent-v2")
        verify = IdentityActionFactory(application=application, type=ActionType.VERIFY, vault_key=first.vault_key)
        rows = [first, second, verify]
        fields = {"reason": "consent_withdrawn", "note": ""}

        confirm = run_action(su_client, "delete_enrolled_vault_keys", rows, apply="1", **fields)
        assert ("Vault entries", 2) in confirm.context["confirmation"]
        assert ("Consent references", "palm-consent-v2") in confirm.context["confirmation"]

        done = run_action(su_client, "delete_enrolled_vault_keys", rows, apply="1", confirm="1", **fields)

        assert page_messages(done) == ["Queued 2 delete_entry commands."]
        assert sorted(VaultCommand.objects.values_list("args__vault_key", flat=True)) == sorted(
            [first.vault_key, second.vault_key]
        )

    def test_a_refusal_sends_none(self, su_client, django_capture_on_commit_callbacks):
        application = ApplicationFactory()
        rows = [IdentityActionFactory(application=application, consent_ref="palm-consent-v2") for _ in range(2)]
        # The second key no longer parses, as if the Application's ID schemes had changed since it was enrolled.
        IdentityAction.objects.filter(pk=rows[1].pk).update(vault_key="uk-1-x")
        fields = {"reason": "consent_withdrawn", "note": ""}

        with django_capture_on_commit_callbacks() as sends:
            response = run_action(su_client, "delete_enrolled_vault_keys", rows, apply="1", confirm="1", **fields)

        assert page_messages(response) == ["These enrolments' entries: not changed (ID_MALFORMED)."]
        assert not VaultCommand.objects.exists()
        assert not LogEntry.objects.exists()
        assert sends == []

    def test_select_all_carries_the_filter_not_every_row(self, su_client, settings):
        """With the changelist's "select all", the page posts back `select_across`, not each row's ID: past
        DATA_UPLOAD_MAX_NUMBER_FIELDS, Django refuses the POST."""
        settings.DATA_UPLOAD_MAX_NUMBER_FIELDS = 20
        application = ApplicationFactory()
        rows = [IdentityActionFactory(application=application, consent_ref="palm-consent-v2") for _ in range(25)]
        IdentityActionFactory(application=application, consent_ref="another-consent")
        url = f"{changelist(IdentityAction)}?q=palm-consent-v2"

        # As the changelist posts "select all": the page's ticked rows, here one, and select_across.
        page = su_client.post(
            url,
            {
                "action": "delete_enrolled_vault_keys",
                "index": "0",
                "select_across": "1",
                "_selected_action": rows[0].pk,
            },
        )
        assert "For: 25 " in page.content.decode()
        confirm = su_client.post(url, posted_back(page, apply="1", reason="consent_withdrawn", note=""))
        assert ("Vault entries", 25) in confirm.context["confirmation"]
        su_client.post(url, posted_back(confirm, confirm="Confirm"))

        assert sorted(VaultCommand.objects.values_list("args__vault_key", flat=True)) == sorted(
            row.vault_key for row in rows
        )

    def test_a_row_matching_after_the_review_stops_the_confirm(self, su_client):
        """Under "select all", Confirm would act on what matches by then, so a confirmation is bound to the rows it
        showed: one that starts matching meanwhile makes Confirm queue nothing and show the confirmation again."""
        application = ApplicationFactory()
        rows = [IdentityActionFactory(application=application, consent_ref="palm-consent-v2") for _ in range(2)]
        url = f"{changelist(IdentityAction)}?q=palm-consent-v2"
        page = su_client.post(
            url,
            {
                "action": "delete_enrolled_vault_keys",
                "index": "0",
                "select_across": "1",
                "_selected_action": rows[0].pk,
            },
        )
        confirm = su_client.post(url, posted_back(page, apply="1", reason="consent_withdrawn", note=""))
        assert ("Vault entries", 2) in confirm.context["confirmation"]
        IdentityActionFactory(application=application, consent_ref="palm-consent-v2")

        again = su_client.post(url, posted_back(confirm, confirm="Confirm"))

        assert not VaultCommand.objects.exists()
        assert ("Vault entries", 3) in again.context["confirmation"]
        assert any("selection changed since it was reviewed" in m for m in page_messages(again))
        su_client.post(url, posted_back(again, confirm="Confirm"))
        assert VaultCommand.objects.count() == 3

    def test_rows_with_no_enrolment_send_nothing(self, su_client):
        verify = IdentityActionFactory(type=ActionType.VERIFY)

        response = run_action(su_client, "delete_enrolled_vault_keys", [verify])

        assert any("None of the selected rows is an enrolment." in m for m in page_messages(response))


class TestOtherActions:
    def test_capture_values(self, su_client):
        application = ApplicationFactory()
        palm = [{"type": "palm", "actions": ["enroll"], "mode": "async", "hand": "left"}]

        bad = run_action(su_client, "set_capture_values", [application], apply="1", modalities='[{"type": "palm"}]')
        assert bad.context["form"].errors["modalities"] == ["Modality 1 doesn't match the config schema's modality."]
        not_a_list = run_action(su_client, "set_capture_values", [application], apply="1", modalities="{}")
        assert not_a_list.context["form"].errors["modalities"] == ["This must be a JSON list."]

        run_action(su_client, "set_capture_values", [application], apply="1", modalities=json.dumps(palm))
        application.refresh_from_db()
        assert application.modalities == palm

    def test_a_capture_values_refusal_is_reported(self, su_client):
        application = ApplicationFactory()
        refusal = services.IdentityChangeRefused("MODALITIES_INVALID")

        with mock.patch.object(services, "set_capture_values", side_effect=refusal):
            response = run_action(su_client, "set_capture_values", [application], apply="1", modalities="[]")

        assert page_messages(response) == [f"{application}: not changed (MODALITIES_INVALID)."]
        assert not LogEntry.objects.exists()

    def test_retry_create_vault(self, su_client):
        waiting = ApplicationFactory().vault
        active = VaultFactory(state=VaultState.ACTIVE)

        response = run_action(su_client, "retry_create_vault", [waiting, active])

        assert list(VaultCommand.objects.values_list("vault", "command")) == [(waiting.pk, "create_vault")]
        assert f"{waiting}: queued create_vault again." in page_messages(response)
        assert any("VAULT_NOT_PENDING_KEYS" in m for m in page_messages(response))

    def test_revoke_then_reinstate(self, su_client):
        member = ApplicationMemberFactory()

        run_action(su_client, "revoke", [member], apply="1", reason="suspended")
        member.refresh_from_db()
        assert member.revoked_at is not None

        # Picking the action only shows its form: one misclick reinstates nobody.
        form = run_action(su_client, "reinstate", [member])
        assert b"Reinstate members" in form.content
        member.refresh_from_db()
        assert member.revoked_at is not None

        run_action(su_client, "reinstate", [member], apply="1", reason="appeal_upheld")
        member.refresh_from_db()
        assert member.revoked_at is None
        assert LogEntry.objects.filter(object_id=str(member.pk)).latest("pk").change_message == (
            "Reinstated (appeal_upheld)."
        )

    @pytest.mark.parametrize(
        "model, actions",
        [
            (Vault, {"retry_create_vault"}),
            (Application, {"set_status", "set_capture_values", "delete_by_vault_key"}),
            (ApplicationMember, {"revoke", "reinstate"}),
            (IdentityAction, {"delete_enrolled_vault_keys"}),
        ],
    )
    def test_only_superusers_are_offered_the_actions(self, rf, model, actions):
        model_admin = admin.site._registry[model]
        request = rf.get(changelist(model))

        request.user = UserFactory(is_staff=True, is_superuser=True)
        assert set(model_admin.get_actions(request)) == actions
        request.user = UserFactory(is_staff=True)
        assert model_admin.get_actions(request) == {}


@pytest.mark.usefixtures("offline_credentials")  # the view makes an SQS client for its URL
class TestDrainOutboxDeadLetterQueue:
    url = reverse("admin:identity_drain_outbox_dlq")

    def test_queues_the_drain_and_logs_it(self, su_client, settings, caplog, committed):
        settings.IDENTITY_VAULT_OUTBOX_DLQ_URL = "https://sqs.eu-west-1.amazonaws.com/1/outbox-dlq"
        assert b"Drain the dead-letter queue" in su_client.get(self.url).content

        with (
            mock.patch.object(tasks.drain_vault_outbox_dlq, "delay") as delay,
            committed(),
            caplog.at_level(logging.INFO, logger="connectid.security"),
        ):
            response = su_client.post(self.url)

        assert response.status_code == 302
        delay.assert_called_once_with()
        assert "event=identity_admin_action action=drain_outbox_dlq" in caplog.text

    def test_a_broker_outage_is_reported(self, su_client, settings):
        settings.IDENTITY_VAULT_OUTBOX_DLQ_URL = "https://sqs.eu-west-1.amazonaws.com/1/outbox-dlq"

        with mock.patch.object(tasks.drain_vault_outbox_dlq, "delay", side_effect=KombuOperationalError):
            response = su_client.post(self.url)

        assert any("broker is down" in m for m in page_messages(response))

    def test_says_when_it_isnt_configured(self, su_client, settings):
        settings.IDENTITY_VAULT_OUTBOX_DLQ_URL = ""

        with mock.patch.object(tasks.drain_vault_outbox_dlq, "delay") as delay:
            assert b"isn't configured" in su_client.get(self.url).content
            su_client.post(self.url)

        delay.assert_not_called()

    def test_superusers_only(self, client):
        client.force_login(UserFactory(is_staff=True), backend=MODEL_BACKEND)

        assert client.get(self.url).status_code == 403

    def test_the_ledger_links_to_it(self, su_client):
        assert self.url.encode() in su_client.get(changelist(IdentityAction)).content
