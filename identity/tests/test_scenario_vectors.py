"""identity-protocols' scenario vectors for the PersonalID party (vectors/README.md, "Scenario vectors"), run
through POST identity/actions/, which runs the ID loop.

Each scenario's Applications, vaults, transport keys and members are made with the vector's own IDs. Each `submit`
step is posted as its exact body, by its user with PersonalID's Basic password, with the view's clock at the step's
`at`. Its answer, whether it was flagged and the inbox messages it caused are matched against the step's
expectation with the reference matcher, and every message must pass the inbox schema. The ledger is matched at the
end. `deliver` and `tick` steps are the vault's, and are left to it.
"""

import json
from contextlib import nullcontext
from datetime import datetime
from types import SimpleNamespace
from unittest import mock

import identity_protocols_vectors as vectors
import pytest
from botocore.exceptions import ClientError
from identity_protocols import messages
from identity_protocols.errors import ProtocolError
from identity_protocols_vectors import matching

from identity import sqs, views
from identity.factories import TenantFactory
from identity.models import (
    Application,
    ApplicationMember,
    IdentityAction,
    SubmissionRejection,
    TransportKey,
    Vault,
)
from identity.refusals import HTTP_STATUS
from identity.tests.conftest import TEST_TRANSPORT_KEY, basic, sent_on_commit
from users.factories import UserFactory

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("identity_switched_on")]

PARTY = "personalid"
# The work identity-protocols-vectors' `requires` names, in its own identifiers: all of it is built here.
LANDED = {"P1a", "P1b", "P2a", "P2b"}
SCENARIOS = vectors.select(kind="scenario", party=PARTY)
INBOX_DOWN = ClientError({"Error": {"Code": "ServiceUnavailable", "Message": ""}}, "SendMessage")


def at(timestamp):
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def passes_inbox_schema(message):
    try:
        messages.check_message("inbox", message)
    except ProtocolError:
        return False
    return True


def set_up(applications, clock):
    """The scenario's Applications as PersonalID holds them, at the scenario's clock, and its users by name."""
    users = {}
    for spec in applications:
        vault = Vault.objects.create(vault_id=spec["vault_id"], tenant=TenantFactory(), state=spec["vault_state"])
        application = Application.objects.create(
            application_id=spec["application_id"],
            vault=vault,
            name=spec["application_id"],
            status=spec["status"],
            id_schemes=spec["id_schemes"],
        )
        for kid in spec["transport_kids"]:
            TransportKey.objects.create(
                vault=vault,
                kid=kid,
                alg="RSA-OAEP-256",
                public_key=TEST_TRANSPORT_KEY["public_key_spki"],
                published_at=at(clock),
            )
        for member in spec["members"]:
            assert member["state"] == "active", "a scenario member's state this runner doesn't set up"
            user = users.get(member["user"]) or UserFactory(username=member["user"])
            users[member["user"]] = user
            ApplicationMember.objects.create(application=application, user=user, uaid=member["uaid"])
    return users


def run_step(step, user):
    """Post one submit step at its time. Returns its answer's status and code (None when accepted), and whether it
    was flagged."""
    submit = step["submit"]
    flagged_before = SubmissionRejection.objects.filter(flagged=True).count()
    inbox = (
        nullcontext()
        if submit.get("inbox_available", True)
        else mock.patch.object(sqs, "send_to_inbox", side_effect=INBOX_DOWN)
    )
    clock = SimpleNamespace(now=lambda: at(step["at"]))
    with mock.patch.object(views, "timezone", clock), inbox, sent_on_commit():
        response = basic(user).post(
            "/identity/actions/", json.dumps(submit["request"]), content_type="application/json"
        )
    body = response.json()
    flagged = SubmissionRejection.objects.filter(flagged=True).count() > flagged_before
    return response.status_code, body.get("error_code", body.get("code")), flagged


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario["id"])
def test_scenario(scenario, vault_queues):
    assert set(scenario["requires"][PARTY]) <= LANDED
    users = set_up(scenario["inputs"]["applications"], scenario["clock"])
    expected_steps = {entry["step"]: entry for entry in scenario["expect"][PARTY]["steps"]}

    for index, step in enumerate(scenario["steps"]):
        if "submit" not in step:
            assert set(step) & {"deliver", "tick"}, f"step {index} has an event this runner doesn't know"
            continue
        status, code, flagged = run_step(step, users[step["submit"]["user"]])
        expected = expected_steps[index]
        assert (status, code, flagged) == (expected["http"], expected["code"], expected["flagged"]), index
        problems = matching.check_step(
            expected["sends"],
            vault_queues.sent(),
            ordered=expected.get("ordered", False),
            validate=passes_inbox_schema,
        )
        assert problems == [], (index, problems)
        assert expected["code"] is None or HTTP_STATUS[expected["code"]] == status

    ledger = {action.action_id: action for action in IdentityAction.objects.all()}
    expected_ledger = scenario["expect"][PARTY]["ledger"]
    assert set(ledger) == set(expected_ledger)
    for action_id, row in expected_ledger.items():
        assert ledger[action_id].state == row["state"], action_id
        assert matching.same_items(row["flags"], ledger[action_id].flags), action_id
