import logging
import threading
import time
from unittest import mock

import pytest
from django.db import connection, transaction
from django.utils import timezone
from identity_protocols.errors import Code

from identity import services, tasks
from identity.factories import (
    ApplicationFactory,
    ApplicationMemberFactory,
    IdentityClientFactory,
    TenantFactory,
    TransportKeyFactory,
    VaultFactory,
)
from identity.models import (
    NOTE_LENGTH,
    Application,
    ApplicationStatus,
    CommandState,
    Tenant,
    TransportKey,
    Vault,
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


def test_an_admin_change_is_logged_only_once_it_commits(admin_user, security_log, django_capture_on_commit_callbacks):
    application = ApplicationFactory(status=ApplicationStatus.ON)

    with django_capture_on_commit_callbacks() as on_commit:
        services.set_application_status(application, ApplicationStatus.OFF, reason="incident", actor=admin_user)
        assert admin_events(security_log) == []

    for callback in on_commit:
        callback()
    assert [event["action"] for event in admin_events(security_log)] == ["set_application_status"]


class TestVaultCommands:
    def test_a_vault_waiting_for_keys_is_asked_again(self, admin_user):
        application = ApplicationFactory()

        command = services.retry_create_vault(application.vault, actor=admin_user)

        assert command.args["applications"] == [{"application_id": application.application_id, "id_schemes": ["uk-1"]}]

    def test_a_vault_with_keys_isnt_asked_again(self, admin_user):
        with pytest.raises(services.IdentityChangeRefused, match="VAULT_NOT_PENDING_KEYS"):
            services.retry_create_vault(VaultFactory(state=VaultState.ACTIVE), actor=admin_user)

    def test_an_admin_delete_names_its_key_and_reason_only(self, admin_user, security_log, committed):
        application = ApplicationFactory()

        with committed():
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

        with pytest.raises(services.IdentityChangeRefused, match="REASON_INVALID"):
            services.reinstate_member(member, reason="Appeal upheld!", actor=admin_user)
        services.reinstate_member(member, reason="appeal_upheld", actor=admin_user)
        member.refresh_from_db()
        assert (member.revoked_at, member.revoke_reason, member.uaid) == (None, "", uaid)
        with pytest.raises(services.IdentityChangeRefused, match="MEMBER_ACTIVE"):
            services.reinstate_member(member, reason="appeal_upheld", actor=admin_user)

    def test_a_reinstatement_logs_its_reason(self, admin_user, security_log, committed):
        member = ApplicationMemberFactory(revoked_at=timezone.now(), revoke_reason="suspended")

        with committed():
            services.reinstate_member(member, reason="appeal_upheld", actor=admin_user)

        [event] = admin_events(security_log)
        assert (event["action"], event["reason"], event["uaid"]) == ("reinstate_member", "appeal_upheld", member.uaid)


class TestProvisioning:
    def test_a_tenant_is_made_once_per_creator_and_ref(self, admin_user, security_log, committed):
        with committed():
            tenant, created = services.provision_tenant(external_ref="connect:org:7", name="Org", actor=admin_user)
            again, created_again = services.provision_tenant(
                external_ref="connect:org:7", name="Org", actor=admin_user
            )
        client_tenant, _ = services.provision_tenant(
            external_ref="connect:org:7", name="Org", client=IdentityClientFactory()
        )

        assert (created, created_again, again) == (True, False, tenant)
        assert client_tenant != tenant
        assert admin_events(security_log) == [
            {
                "event": "identity_admin_action",
                "action": "provision_tenant",
                "actor_id": admin_user.pk,
                "tenant_id": tenant.tenant_id,
            }
        ]

    def test_a_new_application_gets_a_vault_that_asks_for_keys(self, admin_user, settings):
        settings.IDENTITY_VAULT_ENVIRONMENT = "production"
        tenant = TenantFactory()

        application, created = services.provision_application(
            services.ApplicationRequest(tenant, "connect:opportunity:1", "Opp"), actor=admin_user
        )

        assert created
        assert application.status == ApplicationStatus.PROVISIONING
        vault = application.vault
        assert (vault.tenant, vault.state, vault.environment) == (tenant, VaultState.PENDING_KEYS, "production")
        command = VaultCommand.objects.get()
        assert (command.command, command.state, command.issued_by_user) == (
            "create_vault",
            CommandState.PENDING,
            admin_user,
        )
        assert command.args == {
            "vault_id": vault.vault_id,
            "applications": [{"application_id": application.application_id, "id_schemes": ["uk-1"]}],
        }

    def test_an_application_on_an_existing_vault_is_on_at_once(self, admin_user):
        vault = VaultFactory(state=VaultState.ACTIVE)

        application, _ = services.provision_application(
            services.ApplicationRequest(vault.tenant, "connect:opportunity:2", "Opp", vault), actor=admin_user
        )

        assert (application.vault, application.status) == (vault, ApplicationStatus.ON)
        command = VaultCommand.objects.get()
        assert command.command == "register_application"
        assert command.args == {
            "vault_id": vault.vault_id,
            "application_id": application.application_id,
            "id_schemes": ["uk-1"],
        }

    @pytest.mark.parametrize("state, other_tenant", [(VaultState.PENDING_KEYS, False), (VaultState.ACTIVE, True)])
    def test_only_the_tenants_active_vault_can_be_shared(self, admin_user, state, other_tenant):
        vault = VaultFactory(state=state)
        tenant = TenantFactory() if other_tenant else vault.tenant

        with pytest.raises(services.IdentityChangeRefused, match="VAULT_UNAVAILABLE"):
            services.provision_application(services.ApplicationRequest(tenant, "r", "n", vault), actor=admin_user)

        assert not Application.objects.exists()

    def test_a_vault_removed_meanwhile_is_unavailable(self, admin_user):
        vault = VaultFactory(state=VaultState.ACTIVE)
        Vault.objects.filter(pk=vault.pk).update(state=VaultState.REMOVED)  # after the caller loaded `vault`

        with pytest.raises(services.IdentityChangeRefused, match="VAULT_UNAVAILABLE"):
            services.provision_application(
                services.ApplicationRequest(vault.tenant, "connect:opportunity:5", "Opp", vault), actor=admin_user
            )

        assert not Application.objects.exists() and not VaultCommand.objects.exists()

    def test_a_replay_returns_the_same_application(self, admin_user):
        tenant = TenantFactory()
        request = services.ApplicationRequest(tenant, "connect:opportunity:3", "n")
        first, _ = services.provision_application(request, actor=admin_user)

        again, created = services.provision_application(request, actor=admin_user)

        assert (again, created) == (first, False)
        assert VaultCommand.objects.count() == 1

    def test_a_replay_naming_another_tenant_is_a_conflict(self, admin_user):
        services.provision_application(
            services.ApplicationRequest(TenantFactory(), "connect:opportunity:4", "n"), actor=admin_user
        )

        with pytest.raises(services.IdentityChangeRefused, match="CONFLICT"):
            services.provision_application(
                services.ApplicationRequest(TenantFactory(), "connect:opportunity:4", "n"), actor=admin_user
            )

        assert Tenant.objects.count() == 2


class TestRotateTransportKey:
    def test_rotating_a_key_retires_it_and_tells_the_vault(self, admin_user, security_log):
        key = TransportKeyFactory()

        command = services.rotate_transport_key(key, services.AdminChange(admin_user, "compromise", "laptop stolen"))

        key.refresh_from_db()
        assert key.retired_at is not None and key.retire_reason == "compromise"
        assert command.command == "rotate_transport_key"
        assert command.args["kid"] == key.kid and command.note == "laptop stolen"
        assert "laptop stolen" not in security_log.text
        with pytest.raises(services.IdentityChangeRefused, match="KEY_RETIRED"):
            services.rotate_transport_key(key, services.AdminChange(admin_user, "compromise"))

    def test_a_key_rotated_meanwhile_is_retired_and_keeps_its_first_rotation(self, admin_user):
        stale = TransportKeyFactory()
        first = services.rotate_transport_key(
            TransportKey.objects.get(pk=stale.pk), services.AdminChange(admin_user, "compromise")
        )
        retired_at = TransportKey.objects.get(pk=stale.pk).retired_at

        with pytest.raises(services.IdentityChangeRefused, match="KEY_RETIRED"):
            services.rotate_transport_key(stale, services.AdminChange(admin_user, "compromise"))

        assert TransportKey.objects.get(pk=stale.pk).retired_at == retired_at
        assert list(VaultCommand.objects.all()) == [first]

    @pytest.mark.parametrize(
        "change, code",
        [(("Compromised!", ""), "REASON_INVALID"), (("compromise", "x" * (NOTE_LENGTH + 1)), "NOTE_TOO_LONG")],
    )
    def test_a_rotation_takes_a_reason_code_and_a_short_note(self, admin_user, change, code):
        key = TransportKeyFactory()

        with pytest.raises(services.IdentityChangeRefused, match=code):
            services.rotate_transport_key(key, services.AdminChange(admin_user, *change))

        key.refresh_from_db()
        assert key.retired_at is None
        assert not VaultCommand.objects.exists()


def queued_on_an_advisory_lock():
    """Whether another connection is waiting on an advisory lock."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
        return cursor.fetchone()[0] > 0


def in_a_second_call(provision):
    """Start `provision` on another thread and connection, and wait until it queues on the provisioning lock.
    Returns the thread and where its result goes."""
    result = {}

    def call():
        try:
            result["value"] = provision()
        except Exception as error:  # the test asserts on it
            result["value"] = error
        finally:
            connection.close()

    thread = threading.Thread(target=call)
    thread.start()
    deadline = time.monotonic() + 10
    while not queued_on_an_advisory_lock():
        assert thread.is_alive() and time.monotonic() < deadline, "the second call never waited on the lock"
        time.sleep(0.01)  # polling the lock's state, not timing the threads
    return thread, result


@pytest.mark.django_db(transaction=True)
class TestConcurrentProvisioning:
    """Two calls for one creator and ref at once: the second waits on the first's lock, then finds its row, with no
    IntegrityError."""

    @pytest.fixture(autouse=True)
    def no_broker(self):
        with mock.patch.object(tasks.send_vault_command, "delay"):
            yield

    def test_an_application_provisioned_meanwhile_is_returned(self, admin_user):
        request = services.ApplicationRequest(TenantFactory(), "connect:opportunity:9", "Opp")

        with transaction.atomic():
            first, _ = services.provision_application(request, actor=admin_user)
            thread, second = in_a_second_call(lambda: services.provision_application(request, actor=admin_user))
        thread.join(timeout=30)

        assert second["value"] == (first, False)
        assert Application.objects.count() == 1

    def test_a_tenant_provisioned_meanwhile_is_returned(self, admin_user):
        def provision():
            return services.provision_tenant(external_ref="connect:org:9", name="Org", actor=admin_user)

        with transaction.atomic():
            first, _ = provision()
            thread, second = in_a_second_call(provision)
        thread.join(timeout=30)

        assert second["value"] == (first, False)
        assert Tenant.objects.count() == 1
