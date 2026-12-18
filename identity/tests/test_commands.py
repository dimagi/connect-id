import logging
from io import StringIO
from unittest import mock

import pytest
from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.core.management import CommandError, call_command
from django.db import DatabaseError

from identity.factories import TransportKeyFactory, VaultFactory
from identity.models import Application, ApplicationStatus, VaultCommand, VaultState
from users.factories import UserFactory

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin_user():
    return UserFactory(is_staff=True, is_superuser=True)


def run(*args):
    out = StringIO()
    call_command(*args, stdout=out)
    return out.getvalue()


def create(admin_user, *extra, external_ref="connect:opportunity:1"):
    return run(
        "create_identity_application",
        f"--admin={admin_user.username}",
        "--tenant-ref=connect:org:5",
        "--tenant-name=Org",
        f"--external-ref={external_ref}",
        "--name=Opportunity",
        *extra,
    )


class TestCreateIdentityApplication:
    def test_provisions_a_tenant_application_and_vault(self, admin_user, caplog, committed):
        with committed(), caplog.at_level(logging.INFO, logger="connectid.security"):
            output = create(admin_user)

        application = Application.objects.get()
        assert output == (
            f"Created: tenant {application.tenant.tenant_id}, application {application.application_id}, "
            f"vault {application.vault.vault_id}, status provisioning.\n"
        )
        command = VaultCommand.objects.get()
        assert (command.command, command.issued_by_user) == ("create_vault", admin_user)
        assert LogEntry.objects.get(object_id=str(application.pk)).action_flag == ADDITION
        assert "action=provision_application" in caplog.text

    def test_running_it_again_changes_nothing(self, admin_user):
        create(admin_user)

        output = create(admin_user)

        assert output.startswith("Already provisioned:")
        assert (Application.objects.count(), VaultCommand.objects.count()) == (1, 1)

    def test_shares_an_existing_vault(self, admin_user):
        create(admin_user)
        vault = Application.objects.get().vault
        type(vault).objects.filter(pk=vault.pk).update(state=VaultState.ACTIVE)

        create(admin_user, f"--vault={vault.vault_id}", external_ref="connect:opportunity:2")

        shared = Application.objects.get(external_ref="connect:opportunity:2")
        assert (shared.vault, shared.status) == (vault, ApplicationStatus.ON)

    def test_a_refusal_is_an_error(self, admin_user):
        with pytest.raises(CommandError, match="Not provisioned: VAULT_UNAVAILABLE"):
            create(admin_user, f"--vault={VaultFactory().vault_id}")

        assert not Application.objects.exists()

    @pytest.mark.parametrize("admin", [{"is_superuser": False}, {"is_active": False}])
    def test_the_admin_is_an_active_superuser(self, admin):
        with pytest.raises(CommandError, match="isn't an active PersonalID superuser"):
            create(UserFactory(is_staff=True, **{"is_superuser": True} | admin))


class TestRotateTransportKey:
    def test_retires_the_key_and_tells_the_vault(self, admin_user, caplog, committed):
        key = TransportKeyFactory()

        with committed(), caplog.at_level(logging.INFO, logger="connectid.security"):
            output = run(
                "rotate_transport_key",
                key.kid,
                f"--admin={admin_user.username}",
                "--reason=compromise",
                "--note=lost laptop",
            )

        command = VaultCommand.objects.get()
        assert output.startswith(f"Retired {key.kid} and queued rotate_transport_key {command.command_id}.")
        key.refresh_from_db()
        assert key.retired_at is not None
        assert (command.args["kid"], command.reason, command.note) == (key.kid, "compromise", "lost laptop")
        history = LogEntry.objects.get(object_id=str(key.pk))
        assert (history.action_flag, history.change_message) == (
            CHANGE,
            f"Retired (compromise); queued rotate_transport_key {command.command_id}.",
        )
        assert caplog.text.count("event=identity_admin_action action=rotate_transport_key") == 1
        assert "lost laptop" not in caplog.text

    @pytest.mark.parametrize(
        "kid, reason, message",
        [
            ("vlt_00000000000000000000000000:t1", "compromise", "No transport key"),
            (None, "Lost laptop", "--reason is a short lowercase code"),
        ],
    )
    def test_refuses_what_it_cant_do(self, admin_user, kid, reason, message):
        kid = kid or TransportKeyFactory().kid

        with pytest.raises(CommandError, match=message):
            run("rotate_transport_key", kid, f"--admin={admin_user.username}", f"--reason={reason}")

        assert not VaultCommand.objects.exists()

    def test_a_note_is_short(self, admin_user):
        key = TransportKeyFactory()

        with pytest.raises(CommandError, match="--note is at most 200 characters"):
            run(
                "rotate_transport_key",
                key.kid,
                f"--admin={admin_user.username}",
                "--reason=compromise",
                f"--note={'x' * 201}",
            )

        key.refresh_from_db()
        assert key.retired_at is None

    def test_a_failing_history_write_rotates_nothing(self, admin_user, django_capture_on_commit_callbacks, caplog):
        key = TransportKeyFactory()
        failing = mock.patch(
            "identity.management.commands.rotate_transport_key.log_entry", side_effect=DatabaseError("disk full")
        )

        with (
            failing,
            django_capture_on_commit_callbacks(execute=True) as sends,
            caplog.at_level(logging.INFO, logger="connectid.security"),
            pytest.raises(DatabaseError),
        ):
            run("rotate_transport_key", key.kid, f"--admin={admin_user.username}", "--reason=compromise")

        key.refresh_from_db()
        assert key.retired_at is None
        assert not VaultCommand.objects.exists()
        assert sends == []
        assert "identity_admin_action" not in caplog.text

    @pytest.mark.parametrize("abbreviated", [["--not", "lost laptop"], ["--not=lost laptop"]])
    def test_a_note_is_accepted_only_in_full(self, admin_user, abbreviated):
        key = TransportKeyFactory()

        with pytest.raises(CommandError, match="unrecognized arguments"):
            run("rotate_transport_key", key.kid, f"--admin={admin_user.username}", "--reason=compromise", *abbreviated)

        assert not VaultCommand.objects.exists()

    def test_a_retired_key_stays_retired_once(self, admin_user):
        key = TransportKeyFactory()
        run("rotate_transport_key", key.kid, f"--admin={admin_user.username}", "--reason=compromise")

        with pytest.raises(CommandError, match="Not rotated: KEY_RETIRED"):
            run("rotate_transport_key", key.kid, f"--admin={admin_user.username}", "--reason=compromise")
