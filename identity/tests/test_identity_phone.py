"""scripts/identity_phone.py builds uploads that pass PersonalID's checks and open in the vault. Its run against
the mobile API is checked by hand, with `python -m scripts.identity_local`."""

from unittest import mock

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_der_private_key
from identity_protocols.encoding import b64url_decode
from identity_protocols.envelope import check_context, envelope_sha256, open_envelope, parse_header
from identity_protocols.metadata import check_metadata
from identity_protocols.records import check_record

from identity import loop
from identity.factories import ApplicationMemberFactory
from identity.local import DEMO_PASSWORD, DEMO_USERNAME, PORT
from identity.tests.conftest import TEST_TRANSPORT_KEY, phone_config
from scripts import identity_phone as phone

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


@pytest.fixture
def member(db):
    return ApplicationMemberFactory()


def unwrap(kid, encrypted_key):
    private_key = load_der_private_key(b64url_decode(TEST_TRANSPORT_KEY["private_key_pkcs8"]), password=None)
    return private_key.decrypt(encrypted_key, OAEP)


def upload(member, action_type):
    vault_key = None if action_type == "enroll" else phone.uk1(member.uaid)
    return phone.build_upload(phone_config(member), phone.Action(action_type, vault_key))


@pytest.mark.parametrize("action_type", ["enroll", "verify", "delete"])
def test_an_upload_passes_personalids_checks(member, action_type):
    body, header = upload(member, action_type)

    envelope = parse_header(body["envelope"])
    check_context(envelope.header)
    assert envelope.header == header
    metadata = b64url_decode(body["metadata"]) if "metadata" in body else None
    check_metadata(
        action_type, metadata, meta_sha256=header.get("meta_sha256"), model_sha256=header.get("model_sha256")
    )
    loop.check_ids(member.application, member, header)
    assert set(body) == ({"envelope"} if action_type == "delete" else {"envelope", "metadata"})


@pytest.mark.parametrize("action_type", ["enroll", "verify", "delete"])
def test_an_upload_opens_in_the_vault(member, action_type):
    body, header = upload(member, action_type)

    opened = open_envelope(body["envelope"], unwrap)

    dimension = None if action_type == "delete" else phone.EMBEDDING_DIM
    check_record(action_type, opened.plaintext, header.get("model_sha256"), dimension)


def test_an_enrolment_mints_its_vault_key_and_a_verify_names_one(member):
    _, enrolment = upload(member, "enroll")
    body, verify = phone.build_upload(phone_config(member), phone.Action("verify", enrolment["vault_key"]))

    assert verify["vault_key"] == enrolment["vault_key"]
    assert enrolment["vault_key"].startswith(f"uk-1-{member.uaid}-")


class FakeServer:
    """The mobile API's answers, recording each upload."""

    def __init__(self, config):
        self.applications = {"applications": [config]}
        self.uploads = []

    def config(self):
        return self.applications

    def upload(self, body):
        self.uploads.append(body)
        return mock.Mock(status_code=202, text="{}")


@pytest.fixture
def server(member, tmp_path, monkeypatch):
    """A fake mobile API for the phone's commands, with the phone's state in a temporary file."""
    server = FakeServer(phone_config(member))
    monkeypatch.setattr(phone, "STATE_FILE", tmp_path / "phone.json")
    monkeypatch.setattr(phone.Phone, "config", lambda self: server.config())
    monkeypatch.setattr(phone.Phone, "upload", lambda self, body: server.upload(body))
    return server


def test_each_enrolment_mints_a_key_a_verify_names_the_last_and_a_replay_resends_it(server):
    for command in (["enroll"], ["enroll"], ["verify"], ["replay"]):
        phone.main(command)

    first, second, verify, replay = (parse_header(body["envelope"]).header for body in server.uploads)
    assert first["vault_key"] != second["vault_key"]
    assert (verify["type"], verify["vault_key"]) == ("verify", second["vault_key"])
    assert server.uploads[3] == server.uploads[2]
    assert envelope_sha256(server.uploads[3]["envelope"]) == envelope_sha256(server.uploads[2]["envelope"])


def test_ids_can_claim_another_uaid(server):
    phone.main(["enroll", "--as-uaid", "k3f9q2abcd"])

    [upload] = server.uploads
    header = parse_header(upload["envelope"]).header
    assert header["action_id"].startswith("uk-1-k3f9q2abcd-") and header["vault_key"].startswith("uk-1-k3f9q2abcd-")


def test_an_enrolment_names_its_consent_reference_and_a_verify_doesnt(member):
    _, enrolment = phone.build_upload(phone_config(member), phone.Action("enroll"))
    _, verify = phone.build_upload(phone_config(member), phone.Action("verify", enrolment["vault_key"]))

    assert "consent_ref" in enrolment["context"] and "consent_ref" not in verify["context"]


def test_it_signs_in_as_the_seeds_demo_member_on_the_harness_port():
    options = phone.parse_args(["config"])

    assert (options.username, options.password) == (DEMO_USERNAME, DEMO_PASSWORD)
    assert options.server == f"http://localhost:{PORT}"
