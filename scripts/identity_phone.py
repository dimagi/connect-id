"""A scripted phone for PersonalID's identity mobile API, for local runs.

It does what CommCare and the identity app do for an action: it reads the Application config, mints the IDs,
builds a record and its metadata document, seals the record under the config's transport key with identity-protocols,
and uploads both. Every template and sample is synthetic: random unit vectors, under a synthetic model.
It keeps the vault keys it enrolled, and its last upload, in a state file, so a verify or delete can name a key and
`replay` can send the same upload again.

From connect-id's root:

    uv run python -m scripts.identity_phone config
    uv run python -m scripts.identity_phone enroll [--hand left]
    uv run python -m scripts.identity_phone verify [--vault-key KEY]
    uv run python -m scripts.identity_phone delete [--vault-key KEY]
    uv run python -m scripts.identity_phone replay
    uv run python -m scripts.identity_phone enroll --as-uaid OTHER   # another member's uaid: ID_NOT_OWNED

It signs in as the demo member `manage.py seed_local_identity` makes (`identity.local`), against PersonalID as
`scripts.identity_local` runs it, and uses the first Application in the config unless told otherwise. The server's
answers are printed as received: a phone learns nothing more.
"""

import argparse
import json
import random
import struct
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

import requests
from identity_protocols.encoding import b64url_decode, b64url_encode, dumps_compact, sha256_hex
from identity_protocols.envelope import seal

from identity.local import DEMO_PASSWORD, DEMO_USERNAME, PORT

SERVER = f"http://localhost:{PORT}"
STATE_FILE = Path(".identity-phone.json")
TIMEOUT_SECONDS = 30

# What the synthetic captures come from. Without a published model resource the config names no model.
SYNTHETIC_MODEL_SHA256 = sha256_hex(b"identity_phone synthetic model")
EMBEDDING_DIM = 512
TEMPLATES_PER_ENROLMENT = 3
STRATEGIES = {"enroll": "palm.enrol.v1", "verify": "palm.verify.v1"}
# The envelope's fixed header values.
FIXED_HEADER = {"alg": "RSA-OAEP-256", "enc": "A256GCM", "typ": "identity-action", "cty": "application/json", "ver": 1}
DEVICE = {"manufacturer": "SyntheticCo", "model": "Scripted Phone", "sdk_int": 34, "abi": "arm64-v8a"}


def text_of(document):
    """A document's exact bytes as the protocol writes them: compact JSON, ASCII only."""
    return dumps_compact(document).encode("ascii")


def uk1(uaid):
    """A `uk-1` ID, as CommCare mints one: the member's uaid and a random UUID."""
    return f"uk-1-{uaid}-{uuid.uuid4()}"


def synthetic_vector(rng):
    """A random unit vector of EMBEDDING_DIM float32s, little-endian, base64url."""
    values = [rng.gauss(0, 1) for _ in range(EMBEDDING_DIM)]
    norm = sum(value * value for value in values) ** 0.5
    return b64url_encode(struct.pack(f"<{EMBEDDING_DIM}f", *(value / norm for value in values)))


def model_of(config):
    """The model the captures are said to come from: the config's first resource's, or the synthetic one."""
    resources = config.get("resources") or []
    return resources[0]["model_sha256"] if resources else SYNTHETIC_MODEL_SHA256


def record(action_type, hand, model_sha256, rng):
    """The sealed record for an action."""
    if action_type == "delete":
        return {"ver": 1, "reason": "consent_withdrawn"}
    model = {"model_sha256": model_sha256, "embedding_dim": EMBEDDING_DIM, "encoding": "f32le"}
    common = {"ver": 1, "modality": "palm", "strategy": STRATEGIES[action_type], "model": model}
    if action_type == "enroll":
        poses = [{"rotation": 0, "scale": 1.0}] * TEMPLATES_PER_ENROLMENT
        templates = [{"pose": pose, "vector": synthetic_vector(rng)} for pose in poses]
        return {**common, "hand": hand, "templates": templates}
    return {**common, "samples": [{"hand": hand, "vector": synthetic_vector(rng)}]}


def metadata(action_type, captured, model_sha256, hand):
    """The metadata document beside an enrol or verify: one capture per template or sample."""
    captures = [
        {
            "hand": hand,
            "attempts": 1,
            "capture_ms": 2100,
            "engaged_ms": 1600,
            "torch": False,
            "outline_rotation": 0,
            "outline_scale": 1.0,
            "handedness": hand.capitalize(),
            "handedness_score": 0.97,
        }
        for _ in range(captured)
    ]
    document = {
        "ver": 1,
        "commcare_version": "2.66.0",
        "identity_app_version": "0.1.0-scripted",
        "device": DEVICE,
        "model_sha256": model_sha256,
        "strategy": STRATEGIES[action_type],
        "hands": [hand],
        "captures": captures,
    }
    if action_type == "enroll":
        document["self_consistency"] = 0.9
    return document


def context_for(action_type):
    """A new action's header context, as CommCare fills it: an enrolment names its consent reference."""
    context = {
        "form_instance_id": str(uuid.uuid4()),
        "case_id": f"case-{uuid.uuid4().hex[:12]}",
        "created_at": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }
    if action_type == "enroll":
        context["consent_ref"] = "local-consent-v1"
    return context


class Action(NamedTuple):
    """The action a phone uploads: its type, the vault key a verify or delete names (an enrolment mints its own), and
    the hand captured. `document` adds fields to its metadata document, for tests of the server's checks."""

    type: str
    vault_key: str | None = None
    hand: str = "left"
    document: dict | None = None


def build_upload(config, action):
    """An upload of `action` by the config's member: the request body and the envelope header."""
    model_sha256 = model_of(config)
    sealed = record(action.type, action.hand, model_sha256, random.Random())
    header = {
        **FIXED_HEADER,
        "kid": config["encryption"]["kid"],
        "type": action.type,
        "action_id": uk1(config["member"]["uaid"]),
        "application_id": config["application_id"],
        "vault_key": action.vault_key or uk1(config["member"]["uaid"]),
        "context": context_for(action.type),
        "attachments": [],
    }
    body = {}
    if action.type != "delete":
        captured = len(sealed.get("templates") or sealed["samples"])
        text = text_of(metadata(action.type, captured, model_sha256, action.hand) | (action.document or {}))
        header |= {"model_sha256": model_sha256, "meta_sha256": sha256_hex(text)}
        body["metadata"] = b64url_encode(text)
    body["envelope"] = seal(header, text_of(sealed), b64url_decode(config["encryption"]["public_key"]))
    return body, header


class Phone:
    def __init__(self, server, username, password):
        self.server = server.rstrip("/")
        self.session = requests.Session()
        self.session.auth = (username, password)

    def config(self):
        response = self.session.get(f"{self.server}/identity/applications/", timeout=TIMEOUT_SECONDS)
        response.raise_for_status()
        return response.json()

    def upload(self, body):
        return self.session.post(f"{self.server}/identity/actions/", json=body, timeout=TIMEOUT_SECONDS)


def application_config(phone, application_id):
    applications = phone.config()["applications"]
    for config in applications:
        if application_id in (None, config["application_id"]):
            return config
    named = f"Application {application_id}" if application_id else "Application"
    sys.exit(
        f"No {named} in the config. Run manage.py seed_local_identity, and check that IDENTITY_CAPTURE_APP is set and "
        "the Application is on; `python -m scripts.identity_local` does all three."
    )


def load_state():
    return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {"vault_keys": {}, "last_upload": None}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2))


def show(response):
    print(response.status_code, response.text)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--server", default=SERVER)
    parser.add_argument("--username", default=DEMO_USERNAME)
    parser.add_argument("--password", default=DEMO_PASSWORD)
    parser.add_argument("--application", help="An application_id; the config's first Application by default.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("config", help="Print the Application config.")
    commands.add_parser("replay", help="Send the last upload again, byte for byte.")
    enroll = commands.add_parser("enroll", help="Enrol a new vault key.")
    verify = commands.add_parser("verify", help="Verify a vault key: the last one enrolled by default.")
    delete = commands.add_parser("delete", help="Delete a vault key: the last one enrolled by default.")
    for command in (enroll, verify):
        command.add_argument("--hand", choices=["left", "right"], default="left")
    delete.set_defaults(hand="left")
    for command in (verify, delete):
        command.add_argument("--vault-key")
    for command in (enroll, verify, delete):
        command.add_argument(
            "--as-uaid", help="Mint the IDs with this uaid rather than the member's, as only a forger would."
        )
    return parser.parse_args(argv)


def show_config(phone, options, state):
    print(json.dumps(phone.config(), indent=2))


def replay(phone, options, state):
    if not state["last_upload"]:
        sys.exit("Nothing has been uploaded yet.")
    show(phone.upload(state["last_upload"]))


def upload_action(phone, options, state):
    """Enrol, verify or delete for the chosen Application, keeping what a later verify, delete or replay needs."""
    config = application_config(phone, options.application)
    enrolled = state["vault_keys"].setdefault(config["application_id"], [])
    vault_key = None
    if options.command != "enroll":
        vault_key = options.vault_key or (enrolled[-1] if enrolled else None)
        if vault_key is None:
            sys.exit("No vault key enrolled yet: enroll first, or give --vault-key.")
    if options.as_uaid:
        config = {**config, "member": {**config["member"], "uaid": options.as_uaid}}
    body, header = build_upload(config, Action(options.command, vault_key, options.hand))
    response = phone.upload(body)
    show(response)
    if options.command == "enroll" and response.status_code in (200, 202):
        enrolled.append(header["vault_key"])
    state["last_upload"] = body
    save_state(state)


COMMANDS = {
    "config": show_config,
    "replay": replay,
    "enroll": upload_action,
    "verify": upload_action,
    "delete": upload_action,
}


def main(argv=None):
    options = parse_args(argv)
    COMMANDS[options.command](Phone(options.server, options.username, options.password), options, load_state())


if __name__ == "__main__":
    main()
