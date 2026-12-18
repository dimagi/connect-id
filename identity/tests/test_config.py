import logging
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from identity_protocols.schemas import is_valid
from rest_framework.test import APIClient
from waffle.testutils import override_switch

from flags.const import IDENTITY_SERVICES
from identity.apps import check_capture_app
from identity.factories import ApplicationMemberFactory, ApplicationResourceFactory
from identity.models import ApplicationStatus, TransportKey, VaultState
from identity.tests.conftest import basic, bearer, member_of
from identity.throttles import IdentityConfigThrottle

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("identity_switched_on")]

URL = reverse("identity_applications")
CAPTURE_APP = {"package": "com.dimagi.connectid.identity", "cert_sha256": ["ab" * 32], "min_version_code": 3}


@pytest.fixture(autouse=True)
def capture_app(settings):
    settings.IDENTITY_CAPTURE_APP = CAPTURE_APP


def configs(user):
    client = APIClient()
    client.force_authenticate(user)
    response = client.get(URL)
    assert response.status_code == 200
    assert is_valid("config-response.v1", response.json())
    return response.json()["applications"]


def test_a_member_gets_their_applications_config():
    member = member_of()
    key = TransportKey.objects.get(vault=member.application.vault)
    link = ApplicationResourceFactory(application=member.application)

    [config] = configs(member.user)

    resource = link.resource
    assert config == {
        "config_ver": 1,
        "application_id": member.application.application_id,
        "environment": member.application.vault.environment,
        "status": "on",
        "vault": {"vault_id": member.application.vault.vault_id},
        "member": {"uaid": member.uaid, "role": "worker", "state": "active"},
        "id_schemes": ["uk-1"],
        "modalities": member.application.modalities,
        "encryption": {"kid": key.kid, "alg": "RSA-OAEP-256+A256GCM", "public_key": key.public_key, "signature": None},
        "capture_app": CAPTURE_APP,
        "resources": [
            {
                "id": resource.resource_id,
                "name": resource.name,
                "version": resource.version,
                "sha256": resource.bundle_sha256,
                "model_sha256": resource.model_sha256,
                "size": resource.size,
                "requires": resource.requires,
            }
        ],
    }


def test_no_application_is_listed_until_the_capture_app_is_set(settings):
    """Every config names the identity app phones call out to, so none is served without it."""
    settings.IDENTITY_CAPTURE_APP = None
    member = member_of()

    assert configs(member.user) == []


@pytest.mark.parametrize("status", [ApplicationStatus.DRAINING, ApplicationStatus.OFF])
def test_a_draining_or_off_application_reports_its_status(status):
    member = member_of(status)

    [config] = configs(member.user)

    assert config["status"] == status


def test_a_provisioning_application_isnt_listed():
    assert configs(member_of(ApplicationStatus.PROVISIONING).user) == []


def test_a_removed_vault_reports_its_applications_removed():
    member = member_of()
    member.application.vault.state = VaultState.REMOVED
    member.application.vault.save(update_fields=["state"])

    [config] = configs(member.user)

    assert config["status"] == "removed"


@pytest.mark.parametrize("days, listed", [(13, True), (15, False)])
def test_a_revoked_member_sees_the_config_for_14_days(days, listed):
    member = member_of(revoked_at=timezone.now() - timedelta(days=days))

    applications = configs(member.user)

    assert [config["member"]["state"] for config in applications] == (["revoked"] if listed else [])


def test_a_retired_key_awaiting_its_replacement_gives_no_encryption():
    member = member_of()
    TransportKey.objects.filter(vault=member.application.vault).update(retired_at=timezone.now())

    [config] = configs(member.user)

    assert config["encryption"] is None


def test_more_applications_take_no_more_queries(django_assert_num_queries):
    member = member_of()
    configs(member.user)  # warms what the first request caches, such as the switch
    with CaptureQueriesContext(connection) as one:
        configs(member.user)
    for _ in range(2):
        ApplicationMemberFactory(application=member_of().application, user=member.user)

    with django_assert_num_queries(len(one.captured_queries)):
        assert len(configs(member.user)) == 3


def test_only_the_callers_memberships_are_listed():
    member_of()
    other = member_of()

    assert [config["member"]["uaid"] for config in configs(other.user)] == [other.uaid]


def test_logs_how_many_and_nothing_else(caplog):
    member = member_of()

    with caplog.at_level(logging.INFO, logger="identity.views"):
        configs(member.user)

    assert "identity config: applications=1" in caplog.text
    assert member.uaid not in caplog.text and member.application.application_id not in caplog.text


def test_answers_404_while_the_switch_is_off():
    member = member_of()
    client = APIClient()
    client.force_authenticate(member.user)

    with override_switch(IDENTITY_SERVICES, active=False):
        assert client.get(URL).status_code == 404


def test_needs_a_signed_in_member():
    assert APIClient().get(URL).status_code == 401


def test_an_active_unlocked_member_signs_in_with_basic():
    assert basic(member_of().user).get(URL).status_code == 200


@pytest.mark.parametrize("account", [{"is_locked": True}, {"is_active": False}])
def test_a_locked_or_inactive_accounts_basic_password_is_refused(account):
    """Basic itself refuses an inactive account, and the view's permission a locked one."""
    member = member_of()
    type(member.user).objects.filter(pk=member.user.pk).update(**account)
    member.user.refresh_from_db()

    assert basic(member.user).get(URL).status_code == 401


def test_a_valid_bearer_token_is_refused():
    """The identity endpoints take PersonalID's Basic password only."""
    assert bearer(member_of().user).get(URL).status_code == 401


def test_has_its_own_throttle_scope(monkeypatch):
    monkeypatch.setattr(IdentityConfigThrottle, "THROTTLE_RATES", {"identity_config": "1/hour"})
    client = basic(member_of().user)

    assert [client.get(URL).status_code for _ in range(2)] == [200, 429]


@pytest.mark.parametrize(
    "value, errors",
    [
        (None, 0),
        (CAPTURE_APP, 0),
        ({**CAPTURE_APP, "cert_sha256": []}, 1),
        ({**CAPTURE_APP, "cert_sha256": ["AB" * 32]}, 1),
        ({**CAPTURE_APP, "min_version_code": 0}, 1),
        ({**CAPTURE_APP, "package": ""}, 1),
        ("com.dimagi.connectid.identity", 1),
    ],
)
def test_the_capture_app_setting_is_checked(settings, value, errors):
    settings.IDENTITY_CAPTURE_APP = value

    assert len(check_capture_app(None)) == errors
