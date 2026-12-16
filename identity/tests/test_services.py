import logging

import pytest
from identity_protocols.errors import Code

from identity import services
from identity.factories import (
    ApplicationFactory,
    ApplicationMemberFactory,
    VaultFactory,
)
from identity.models import (
    NOTE_LENGTH,
    ApplicationStatus,
    VaultCommand,
    VaultState,
)
from users.factories import UserFactory

pytestmark = pytest.mark.django_db

VAULT_KEY = "uk-1-0123456789-1b4e28ba-2fa1-41d2-883f-0016d3cca427"


@pytest.fixture
def admin_user():
    return UserFactory(is_staff=True, is_superuser=True)


@pytest.fixture
def security_log(caplog):
    caplog.set_level(logging.INFO, logger="connectid.security")
    return caplog


def admin_events(caplog):
    return [
        r.security_event
        for r in caplog.records
        if getattr(r, "security_event", {}).get("event") == "identity_admin_action"
    ]


class TestVaultCommands:
    def test_a_vault_waiting_for_keys_is_asked_again(self, admin_user):
        application = ApplicationFactory()

        command = services.retry_create_vault(application.vault, actor=admin_user)

        assert command.args["applications"] == [{"application_id": application.application_id, "id_schemes": ["uk-1"]}]

    def test_a_vault_with_keys_isnt_asked_again(self, admin_user):
        with pytest.raises(services.IdentityChangeRefused, match="VAULT_NOT_PENDING_KEYS"):
            services.retry_create_vault(VaultFactory(state=VaultState.ACTIVE), actor=admin_user)

    def test_an_admin_delete_names_its_key_and_reason_only(self, admin_user, security_log):
        application = ApplicationFactory()

        command = services.delete_entry(
            application, VAULT_KEY, services.AdminChange(admin_user, "consent_withdrawn", "called the office")
        )

        assert command.args == {
            "vault_id": application.vault.vault_id,
            "application_id": application.application_id,
            "vault_key": VAULT_KEY,
            "reason": "consent_withdrawn",
        }
        [event] = admin_events(security_log)
        assert (event["action"], event["reason"], event["command_id"]) == (
            "delete_entry",
            "consent_withdrawn",
            str(command.command_id),
        )
        assert "called the office" not in security_log.text

    @pytest.mark.parametrize(
        "vault_key, code, step",
        [
            ("not an id", Code.ID_MALFORMED, 1),
            ("pds-1-abc", Code.ID_SCHEME_UNKNOWN, 2),
            ("uk-1-x", Code.ID_MALFORMED, 3),
        ],
    )
    def test_a_key_must_pass_the_id_loops_first_steps(self, admin_user, vault_key, code, step):
        with pytest.raises(services.IdentityChangeRefused) as refused:
            services.delete_entry(ApplicationFactory(), vault_key, services.AdminChange(admin_user, "other"))

        assert (refused.value.code, refused.value.detail) == (code, step)
        assert not VaultCommand.objects.exists()

    @pytest.mark.parametrize(
        "change, code",
        [(("incident", ""), "REASON_INVALID"), (("other", "x" * (NOTE_LENGTH + 1)), "NOTE_TOO_LONG")],
    )
    def test_a_delete_takes_a_delete_reason_and_a_short_note(self, admin_user, change, code):
        with pytest.raises(services.IdentityChangeRefused, match=code):
            services.delete_entry(ApplicationFactory(), VAULT_KEY, services.AdminChange(admin_user, *change))

        assert not VaultCommand.objects.exists()


@pytest.mark.parametrize("reason", ["", "Incident", "has space", "1st", "x" * 65, None])
def test_a_reason_is_a_short_lowercase_code(reason):
    with pytest.raises(services.IdentityChangeRefused, match="REASON_INVALID"):
        services.check_reason_code(reason)


@pytest.mark.parametrize("reason", ["incident", "removal_runbook", "ops.v2-check", "x" * 64])
def test_a_reason_code_passes(reason):
    services.check_reason_code(reason)


class TestApplications:
    @pytest.mark.parametrize("status", ["on", "draining", "off"])
    def test_status(self, admin_user, status):
        application = ApplicationFactory(status=ApplicationStatus.ON)

        services.set_application_status(application, status, reason="incident", actor=admin_user)

        application.refresh_from_db()
        assert application.status == status

    def test_a_status_change_takes_a_reason_code(self, admin_user):
        application = ApplicationFactory(status=ApplicationStatus.ON)

        with pytest.raises(services.IdentityChangeRefused, match="REASON_INVALID"):
            services.set_application_status(application, "off", reason="Out of hours", actor=admin_user)

        application.refresh_from_db()
        assert application.status == ApplicationStatus.ON

    def test_a_provisioning_application_waits_for_its_keys(self, admin_user):
        with pytest.raises(services.IdentityChangeRefused, match="APPLICATION_PROVISIONING"):
            services.set_application_status(ApplicationFactory(), "on", reason="x", actor=admin_user)
        with pytest.raises(services.IdentityChangeRefused, match="STATUS_NOT_SETTABLE"):
            services.set_application_status(
                ApplicationFactory(status=ApplicationStatus.ON), "provisioning", reason="x", actor=admin_user
            )

    def test_capture_values_are_checked(self, admin_user):
        application = ApplicationFactory()
        palm = {"type": "palm", "actions": ["enroll", "verify"], "mode": "async", "hand": "either"}

        services.set_capture_values(application, [palm], actor=admin_user)
        with pytest.raises(services.IdentityChangeRefused, match="MODALITIES_INVALID") as refused:
            services.set_capture_values(application, [palm, palm | {"hand": "both"}], actor=admin_user)
        assert refused.value.detail == 2
        with pytest.raises(services.IdentityChangeRefused, match="MODALITIES_INVALID") as refused:
            services.set_capture_values(application, palm, actor=admin_user)
        assert refused.value.detail is None

        application.refresh_from_db()
        assert application.modalities == [palm]


class TestMembers:
    def test_revoke_and_reinstate_keep_the_uaid(self, admin_user):
        member = ApplicationMemberFactory()
        uaid = member.uaid

        with pytest.raises(services.IdentityChangeRefused, match="REASON_INVALID"):
            services.revoke_member(member, reason="Suspended for fraud", actor=admin_user)
        services.revoke_member(member, reason="suspended", actor=admin_user)
        member.refresh_from_db()
        assert member.revoked_at is not None and member.revoke_reason == "suspended"
        with pytest.raises(services.IdentityChangeRefused, match="MEMBER_REVOKED"):
            services.revoke_member(member, reason="suspended", actor=admin_user)

        services.reinstate_member(member, actor=admin_user)
        member.refresh_from_db()
        assert (member.revoked_at, member.revoke_reason, member.uaid) == (None, "", uaid)
        with pytest.raises(services.IdentityChangeRefused, match="MEMBER_ACTIVE"):
            services.reinstate_member(member, actor=admin_user)
