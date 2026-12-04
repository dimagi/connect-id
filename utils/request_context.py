"""What is known about the request being handled, for code that logs without having the request in hand.

`utils.middleware.RequestLoggingMiddleware` opens a context for each request and closes it when the response
is ready. Outside a request (a Celery task, a management command) there is none.
"""

import ipaddress
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

from django.http import HttpRequest
from rest_framework.throttling import BaseThrottle

UNKNOWN_IP = "?"


@dataclass
class RequestContext:
    request: HttpRequest
    # Random per request, on the request line and on every security event logged while handling it.
    request_id: str
    ip: str
    # How many security events have been logged for this request (see utils.security_log).
    security_events: int = 0


_current: ContextVar[RequestContext | None] = ContextVar("request_context", default=None)


@contextmanager
def open_for(request: HttpRequest) -> Iterator[RequestContext]:
    """The context for `request`, current until the `with` block ends, however it ends."""
    context = RequestContext(request=request, request_id=uuid.uuid4().hex[:16], ip=client_ip(request))
    token = _current.set(context)
    try:
        yield context
    finally:
        _current.reset(token)


def current() -> RequestContext | None:
    return _current.get()


def client_ip(request: HttpRequest) -> str:
    """The client's address as the DRF throttles see it: `NUM_PROXIES` entries from the right of
    X-Forwarded-For, so entries the client sent itself are not used.

    A request that skipped a proxy can still put its own text there, so anything that isn't an IP address
    becomes `?` rather than reaching a log line. That includes an IPv6 address with a scope ID
    (`fe80::1%eth0`): ipaddress accepts any text after the `%`, spaces and newlines included.
    """
    ident = BaseThrottle().get_ident(request)
    try:
        address = ipaddress.ip_address((ident or "").strip())
    except ValueError:
        return UNKNOWN_IP
    if getattr(address, "scope_id", None) is not None:
        return UNKNOWN_IP
    return str(address)
