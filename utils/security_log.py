"""Security events: who tried to get in, what was refused, and what changed on an account.

Each event is one line from the `connectid.security` logger, `security_event event=<name> key=value ...`,
so they can be searched and counted in the logs (see docs/security-logging.md). Inside a request the line
also carries the route, the client IP and the request ID of its `connectid.requests` line.
"""

import asyncio
import logging
import re

from utils import request_context

logger = logging.getLogger("connectid.security")

# Refusals
AUTH_FAILED = "auth_failed"
PERMISSION_DENIED = "permission_denied"
THROTTLED = "throttled"
REQUEST_DENIED = "request_denied"
HEALTH_CHECK_DENIED = "health_check_denied"
# Logins
LOGIN_FAILED = "login_failed"
LOGIN_SUCCEEDED = "login_succeeded"
LOGIN_FROM_DIFFERENT_DEVICE = "login_from_different_device"
# Codes
OTP_FAILED = "otp_failed"
BACKUP_CODE_FAILED = "backup_code_failed"
# Account changes
ACCOUNT_LOCKED = "account_locked"
ACCOUNT_UNLOCKED = "account_unlocked"
ACCOUNT_RECOVERED = "account_recovered"
RECOVERY_PIN_CHANGED = "recovery_pin_changed"
PASSWORD_CHANGED = "password_changed"
# Identity Services
IDENTITY_ADMIN_ACTION = "identity_admin_action"
IDENTITY_OUTBOX_UNAPPLIED = "identity_outbox_unapplied"
IDENTITY_SUBMISSION_FLAGGED = "identity_submission_flagged"

UNSAFE_VALUE = "?"
_SAFE_VALUE = re.compile(r"[A-Za-z0-9_.:@+\-]{1,64}")


def log_security_event(event: str, level: int = logging.WARNING, **fields):
    """Log a security event. Failures and refusals are warnings; pass `logging.INFO` for things that succeeded.

    `fields` say what happened and to which account (`user_id`). Never pass a secret (password, OTP, PIN,
    token) or a full phone number or email address. A field that is None is left out, and text that isn't a
    plain token is logged as `?`, so a value the caller chose (a username, say) cannot forge a log line.
    """
    logged = {"event": event}
    logged.update({name: _clean(value) for name, value in fields.items() if value is not None})

    context = request_context.current()
    if context is not None:
        request = context.request
        match = request.resolver_match
        if match is not None:
            logged["route"] = f"/{match.route}"
        actor_id = _actor_id(request)
        if actor_id is not None and actor_id != fields.get("user_id"):
            logged["actor_id"] = actor_id
        logged["ip"] = context.ip
        logged["request_id"] = context.request_id
        context.security_events += 1

    message = " ".join(["security_event", *(f"{name}={value}" for name, value in logged.items())])
    logger.log(level, message, extra={"security_event": logged})


def _clean(value):
    if isinstance(value, bool | int):
        return value
    value = str(value)
    return value if _SAFE_VALUE.fullmatch(value) else UNSAFE_VALUE


def _actor_id(request):
    """The pk of the signed-in caller, if there is one. Fake users (services, sessions) have none.

    Left out in async code (the /status/ view): `request.user` may still have to load the session's user, a
    database query Django refuses to run there.
    """
    if _in_event_loop():
        return None
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return None
    return user.pk


def _in_event_loop():
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True
