import json
import secrets
import sys
from unittest import mock

import pytest
import sentry_sdk
from django.core.management import call_command
from django.db import IntegrityError, transaction
from sentry_sdk.integrations.argv import ArgvIntegration
from sentry_sdk.transport import Transport

from identity import services
from identity.factories import ApplicationResourceFactory, TransportKeyFactory
from identity.sentry import before_send
from identity.sqs import Queue
from users.factories import UserFactory

pytestmark = pytest.mark.django_db


@pytest.fixture
def sentry_events(settings):
    """A Sentry client configured as production's, with the argv integration production gets by default, whose events
    are kept here instead of sent. The client before it is put back afterwards."""
    events = []

    class Capture(Transport):
        def capture_envelope(self, envelope):
            event = envelope.get_event()
            if event is not None:
                events.append(event)

    previous = sentry_sdk.get_client()
    sentry_sdk.init(
        dsn="https://key@sentry.invalid/1",
        transport=Capture,
        default_integrations=False,
        integrations=[ArgvIntegration()],
        data_collection=settings.SENTRY_DATA_COLLECTION,
        before_send=settings.SENTRY_BEFORE_SEND,
    )
    yield events
    sentry_sdk.get_global_scope().set_client(previous)


CAPTURE = """
def capture():
    try:
        run()
    except Exception as error:
        sentry_sdk.capture_exception(error)
"""


def capture_in(module, body, **names):
    """Run `body` in a function of `module`, outside the identity app, catching and capturing what it raises, so the
    event's outermost frame isn't identity code."""
    namespace = {"__name__": module, "sentry_sdk": sentry_sdk, **names}
    source = "def run():\n" + "".join(f"    {line}\n" for line in body.splitlines()) + CAPTURE
    exec(source, namespace)
    namespace["capture"]()


def frames(event):
    return [frame for value in event["exception"]["values"] for frame in value["stacktrace"]["frames"]]


def test_production_uses_the_hook(settings):
    assert settings.SENTRY_BEFORE_SEND is before_send


def test_a_database_error_from_identity_code_names_only_its_class_and_constraint(sentry_events):
    link = ApplicationResourceFactory()
    try:
        with transaction.atomic():
            ApplicationResourceFactory(application=link.application, resource=link.resource)
    except IntegrityError as error:
        sentry_sdk.capture_exception(error)

    [event] = sentry_events
    values = {value["type"]: value["value"] for value in event["exception"]["values"]}
    assert values["IntegrityError"] == "IntegrityError on constraint identity_application_resource_once"
    assert values["UniqueViolation"] == "UniqueViolation on constraint identity_application_resource_once"
    assert "Failing row" not in json.dumps(event)
    assert not [frame for frame in frames(event) if "vars" in frame]


def test_an_error_inside_boto3_through_identity_code_loses_its_frames_variables(sentry_events, settings):
    settings.IDENTITY_VAULT_REGION = "eu-west-1"
    # Made at run time: Sentry sends source lines too, and a literal would be on one.
    queue_url = f"https://sqs.eu-west-1.amazonaws.com/1/{secrets.token_hex(16)}"
    capture_in(
        "users.elsewhere", "Queue(queue_url).receive(wait_seconds='not a number')", Queue=Queue, queue_url=queue_url
    )

    [event] = sentry_events
    modules = [frame["module"] for frame in frames(event)]
    assert modules[0] == "users.elsewhere"
    assert "identity.sqs" in modules and any(module.startswith("botocore.") for module in modules)
    assert not [frame for frame in frames(event) if "vars" in frame]
    assert queue_url not in json.dumps(event)


def test_an_error_inside_boto3_elsewhere_keeps_its_variables(sentry_events):
    # S3 storage runs through boto3 too, outside identity code.
    capture_in(
        "users.storage",
        "client = boto3.client('s3', region_name='eu-west-1', aws_access_key_id='x', aws_secret_access_key='x')\n"
        "client.put_object(Bucket='photos', Key=1, Body=b'')",
        boto3=__import__("boto3"),
    )

    [event] = sentry_events
    assert not any(frame["module"].startswith("identity") for frame in frames(event))
    assert [frame for frame in frames(event) if frame["module"].startswith("botocore.") and "vars" in frame]


def test_an_event_from_elsewhere_keeps_its_variables(sentry_events):
    capture_in("users.elsewhere", "reason = 'kept'\nraise ValueError('not identity code')")

    [event] = sentry_events
    run = next(frame for frame in frames(event) if frame["function"] == "run")
    assert run["module"] == "users.elsewhere"
    assert "reason" in run["vars"]


def test_an_identity_event_loses_the_request_body_and_query_string():
    event = {
        "exception": {"values": [{"type": "ValueError", "stacktrace": {"frames": [{"module": "identity.outbox"}]}}]},
        "request": {"url": "/admin/identity/", "data": {"envelope": "x"}, "query_string": "q=someone"},
    }

    assert before_send(event, {}) == {
        "exception": {"values": [{"type": "ValueError", "stacktrace": {"frames": [{"module": "identity.outbox"}]}}]},
        "request": {"url": "/admin/identity/"},
    }


@pytest.mark.parametrize("path", ["/admin/identity/applicationmember/", "/identity/actions/"])
def test_a_request_under_the_identity_admin_or_mobile_routes_counts_without_identity_frames(path):
    frame = {"module": "django.template.base", "vars": {"value": {"verify": {"score": 0.91}}}}
    event = {
        "exception": {"values": [{"type": "ValueError", "stacktrace": {"frames": [frame]}}]},
        "request": {"url": f"https://connectid.dimagi.com{path}", "query_string": "q=someone"},
    }

    scrubbed = before_send(event, {})

    assert "vars" not in scrubbed["exception"]["values"][0]["stacktrace"]["frames"][0]
    assert "query_string" not in scrubbed["request"]


def test_other_requests_keep_their_query_string():
    event = {
        "exception": {
            "values": [{"type": "ValueError", "stacktrace": {"frames": [{"module": "users.views", "vars": {}}]}}]
        },
        "request": {"url": "https://connectid.dimagi.com/admin/users/connectuser/", "query_string": "q=x"},
    }

    assert before_send(event, {})["request"]["query_string"] == "q=x"


def test_a_thread_stack_through_identity_code_counts():
    event = {
        "threads": {"values": [{"stacktrace": {"frames": [{"module": "identity_protocols.messages", "vars": {}}]}}]}
    }

    assert "vars" not in before_send(event, {})["threads"]["values"][0]["stacktrace"]["frames"][0]


def test_a_failing_rotation_never_sends_its_note(sentry_events, monkeypatch):
    """The argv integration puts the command line in `extra`, and rotate_transport_key's --note is never logged."""
    key = TransportKeyFactory()
    admin = UserFactory(is_superuser=True)
    note = f"note-{secrets.token_hex(8)}"
    arguments = [key.kid, "--admin", admin.username, "--reason", "compromise", "--note", note]
    monkeypatch.setattr(sys, "argv", ["manage.py", "rotate_transport_key", *arguments])

    with mock.patch.object(services, "rotate_transport_key", side_effect=RuntimeError("a bug")):
        try:
            call_command("rotate_transport_key", *arguments)
        except RuntimeError as error:
            sentry_sdk.capture_exception(error)

    [event] = sentry_events
    assert "sys.argv" not in event.get("extra", {})
    assert note not in json.dumps(event)


@pytest.mark.parametrize(
    "note",
    [["--note", "lost laptop"], ["--note=lost laptop"], ["--not", "lost laptop"]],
    ids=["--note x", "--note=x", "--not x"],
)
def test_any_event_whose_command_line_has_a_note_loses_it(note):
    """An error can come before identity code runs, as in Django's startup, so not only identity events."""
    argv = ["manage.py", "rotate_transport_key", "vlt_x:t1", "--admin=ops", *note]
    event = {"message": "startup failed", "extra": {"sys.argv": argv, "other": 1}}

    assert before_send(event, {})["extra"] == {"other": 1}


def test_another_events_command_line_is_kept():
    argv = ["manage.py", "migrate", "--noinput"]

    assert before_send({"message": "migrate failed", "extra": {"sys.argv": argv}}, {})["extra"] == {"sys.argv": argv}


def test_a_message_events_own_stack_trace_counts_and_loses_its_variables():
    """With attach_stacktrace on, a message event carries its frames at the top level, not under an exception."""
    frame = {"module": "identity.outbox", "vars": {"result": {"verify": {"score": 0.91}}}}
    event = {"message": "drain slow", "stacktrace": {"frames": [frame]}, "request": {"query_string": "q=someone"}}

    scrubbed = before_send(event, {})

    assert "vars" not in scrubbed["stacktrace"]["frames"][0]
    assert "query_string" not in scrubbed["request"]


def test_a_noted_command_lines_frames_lose_their_variables(sentry_events, monkeypatch):
    """A command that fails before identity code runs, such as during Django's startup, still holds its note in a
    frame: `execute_from_command_line(argv)` keeps `argv` as a local."""
    note = f"lost laptop {secrets.token_hex(4)}"
    argv = ["manage.py", "rotate_transport_key", "vlt_x:t1", "--admin=ops", "--reason=compromise", "--note", note]
    monkeypatch.setattr(sys, "argv", argv)

    capture_in("django.core.management", "command_line = list(argv)\nraise RuntimeError('startup failed')", argv=argv)

    [event] = sentry_events
    assert all("vars" not in frame for frame in frames(event))
    assert note not in json.dumps(event)
