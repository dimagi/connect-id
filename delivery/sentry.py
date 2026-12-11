"""Keeps one-time codes out of Sentry. The full phone number is kept: only the codes are filtered.

Sentry attaches the local variables of each stack frame to its events, and a code being sent sits in several of
them (the code, the SMS text, Meta's payload, the vendor's own frames). So the codes are filtered by value, from
every event of the request that sent them.
"""

from contextvars import ContextVar

import sentry_sdk

FILTERED = "[Filtered]"

# The codes sent in the current request, with its Sentry isolation scope. One value per thread, which the next request
# replaces, so nothing builds up. The scope itself is kept, not its id(): a freed scope's id is reused by the next one.
_codes_sent: ContextVar[tuple[object, frozenset[str]]] = ContextVar("otp_codes_sent", default=(None, frozenset()))


def keep_out_of_sentry(code: str):
    """Filter `code` from the Sentry events of this request, including one raised after the send returns."""
    scope = sentry_sdk.get_isolation_scope()
    owner, codes = _codes_sent.get()
    _codes_sent.set((scope, (codes if owner is scope else frozenset()) | {code}))


def filter_codes(event: dict) -> dict:
    """Replace the codes sent in this request wherever they appear in the event. For Sentry's before_send."""
    owner, codes = _codes_sent.get()
    if not codes or owner is not sentry_sdk.get_isolation_scope():
        return event
    return _filter(event, codes)


def _filter(value, codes: frozenset[str]):
    if isinstance(value, str):
        for code in codes:
            value = value.replace(code, FILTERED)
        return value
    if isinstance(value, dict):
        return {key: _filter(item, codes) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_filter(item, codes) for item in value]
    return value
