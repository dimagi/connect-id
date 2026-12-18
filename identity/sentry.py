"""What Sentry may receive from identity code.

An identity event is one whose stack passes through the `identity` app or identity-protocols, or that comes from a
request under the identity admin (`/admin/identity/`) or the mobile identity endpoints (`/identity/`). Identity code
holds envelopes, metadata documents and the vault's results; a mobile request's body is an envelope and its metadata,
even in a frame that isn't identity code; and an identity admin page can render a result or a note, or be searched by
username. So an identity event loses:
- every frame's local variables;
- the request body and query string;
- the command line, which sentry-sdk's argv integration adds as `extra["sys.argv"]`, since a management command's
  arguments can hold a note that is never logged;
- a database error's message, which becomes its class and the constraint it broke, since PostgreSQL's message can
  quote the failing row.

An event whose command line passes a note (`--note`) is scrubbed as an identity event is, whatever its stack: a
management command's note is never logged, and an error can come before any identity code runs, such as during
Django's startup, where a frame still holds the command line. Other events keep their command line and variables. A
command that takes a note accepts its options only in full (`identity.management.admin.FullOptionNames`), and any
prefix of `--note` down to `--n` counts as a note anyway, so an abbreviation argparse might accept is never missed.

The SQS client is boto3, but boto3 doesn't make an event an identity event: every send and receive of identity's
goes through `identity.sqs`, which is on the stack, while S3 storage elsewhere in PersonalID also runs through
boto3 and keeps its variables.

settings.py imports this before Django is set up, so it imports nothing from Django.
"""

from urllib.parse import urlsplit

IDENTITY_MODULES = ("identity", "identity_protocols")
IDENTITY_PATH_PREFIXES = ("/admin/identity/", "/identity/")
DATABASE_ERROR_MODULES = ("django.db.utils", "psycopg2", "psycopg2.errors")
NOTE_OPTION = "--note"
SHORTEST_NOTE_PREFIX = "--n"


def before_send(event, hint):
    if _is_identity_event(event) or _has_a_note(_command_line(event)):
        _scrub(event, hint)
    return event


def _scrub(event, hint):
    """What an identity event, or one whose command line passes a note, loses."""
    for frame in _frames(event):
        frame.pop("vars", None)
    _drop_request_payload(event)
    _drop_command_line(event)
    _name_database_errors(event, _constraint(hint.get("exc_info")))


def _drop_request_payload(event):
    request = event.get("request")
    if isinstance(request, dict):
        request.pop("data", None)
        request.pop("query_string", None)


def _drop_command_line(event):
    extra = event.get("extra")
    if isinstance(extra, dict):
        extra.pop("sys.argv", None)


def _name_database_errors(event, constraint):
    """A database error's message becomes its class, and the constraint it broke if there is one."""
    for value in _exception_values(event):
        if value.get("module") in DATABASE_ERROR_MODULES:
            value["value"] = f"{value.get('type')} on constraint {constraint}" if constraint else value.get("type")


def _command_line(event):
    extra = event.get("extra")
    return extra.get("sys.argv") if isinstance(extra, dict) else None


def _has_a_note(argv):
    """Whether a command line passes a note: `--note`, or any prefix of it down to `--n`, alone or with `=<value>`."""
    return isinstance(argv, list) and any(isinstance(arg, str) and _is_a_note_option(arg) for arg in argv)


def _is_a_note_option(arg):
    name = arg.split("=", 1)[0]
    return len(name) >= len(SHORTEST_NOTE_PREFIX) and NOTE_OPTION.startswith(name)


def _is_identity_event(event):
    if any(_is_identity_module(frame.get("module")) for frame in _frames(event)):
        return True
    url = (event.get("request") or {}).get("url")
    return isinstance(url, str) and urlsplit(url).path.startswith(IDENTITY_PATH_PREFIXES)


def _is_identity_module(module):
    return isinstance(module, str) and any(
        module == name or module.startswith(f"{name}.") for name in IDENTITY_MODULES
    )


def _exception_values(event):
    return (event.get("exception") or {}).get("values") or []


def _frames(event):
    """Every frame in the event: its exceptions', its threads', and a message event's own stack trace."""
    stacks = [value.get("stacktrace") for value in _exception_values(event)]
    stacks += [thread.get("stacktrace") for thread in (event.get("threads") or {}).get("values") or []]
    stacks.append(event.get("stacktrace"))
    for stack in stacks:
        yield from (stack or {}).get("frames") or []


def _constraint(exc_info):
    """The constraint PostgreSQL names for the error or one it was raised from, or None."""
    error = exc_info[1] if exc_info else None
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        name = getattr(getattr(error, "diag", None), "constraint_name", None)
        if name:
            return name
        error = error.__cause__ or error.__context__
    return None
