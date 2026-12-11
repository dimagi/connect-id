"""A failed OTP send must not put the code into Sentry. The phone number is kept, to find the user's problem."""

import json
import logging
import runpy
from unittest import mock

import pytest
import sentry_sdk
from django.conf import settings
from phonenumber_field.phonenumber import to_python
from sentry_sdk.integrations.logging import LoggingIntegration

from connectid.settings import sentry_before_send
from delivery.base import SendError, SendRateLimitedError, SendResult
from delivery.channels import DeliveryChannel
from delivery.sentry import filter_codes, keep_out_of_sentry

# Constants, so that the test doesn't find them in the source lines Sentry attaches to each stack frame.
TO = "+265991234567"
CODE = "482915"


@pytest.fixture
def sentry_events():
    """Sentry set up as settings.py sets it up for production. Records each event as it would be sent."""
    events = []
    sentry_sdk.init(
        dsn="https://key@sentry.invalid/1",
        integrations=[LoggingIntegration(event_level=logging.ERROR, level=None)],
        data_collection=settings.SENTRY_DATA_COLLECTION,
        # Returns None, so nothing is sent.
        before_send=lambda event, hint: events.append(sentry_before_send(event, hint)),
    )
    try:
        yield events
    finally:
        sentry_sdk.init()


def _send_and_report(channel):
    """Send in a request of its own, and report the error to Sentry as an unhandled one would be."""
    with sentry_sdk.isolation_scope():
        try:
            channel.send_otp(to=to_python(TO), code=CODE)
        except SendError as e:
            sentry_sdk.capture_exception(e)


def _assert_code_filtered_and_number_kept(events):
    assert events
    for event in events:
        sent = json.dumps(event, default=str)
        assert CODE not in sent
    # The number is in the stack frames of the exception.
    assert any("991234567" in json.dumps(event, default=str) for event in events)


def test_failed_sms_send_events_leave_out_the_code(sentry_events):
    """The failure is logged as an error, and the error itself reaches Sentry too when nothing handles it (SMS)."""
    with mock.patch("sms.get_vendor") as get_vendor:
        get_vendor.return_value.send.side_effect = SendError(
            vendor="twilio", message="refused", vendor_error_code="21211"
        )
        _send_and_report(DeliveryChannel.SMS)

    logged, unhandled = sentry_events
    assert "vendor_error_code=21211" in logged["logentry"]["formatted"]
    _assert_code_filtered_and_number_kept(sentry_events)


def test_failed_whatsapp_send_events_leave_out_the_code(sentry_events, whatsapp_settings, meta_api, meta_reply):
    """The code is in Meta's payload as well as in the code variable."""
    meta_api.return_value = meta_reply(status_code=400, body={"error": {"message": "no", "code": 131048}})

    _send_and_report(DeliveryChannel.WHATSAPP)

    _assert_code_filtered_and_number_kept(sentry_events)


def test_codes_are_filtered_only_in_the_request_that_sent_them():
    with sentry_sdk.isolation_scope():
        keep_out_of_sentry(CODE)
        assert filter_codes({"message": f"code {CODE}"}) == {"message": "code [Filtered]"}
    with sentry_sdk.isolation_scope():
        assert filter_codes({"message": f"code {CODE}"}) == {"message": f"code {CODE}"}


def test_settings_register_the_filter_with_sentry():
    """settings.py only sets Sentry up when SENTRY_DSN is set, so load it again with one."""
    with (
        mock.patch.dict("os.environ", {"SENTRY_DSN": "https://key@sentry.invalid/1"}),
        mock.patch("sentry_sdk.init") as init,
    ):
        runpy.run_module("connectid.settings")

    assert init.call_args.kwargs["before_send"].__name__ == "sentry_before_send"


def test_events_after_a_successful_send_leave_out_the_code(sentry_events):
    with mock.patch("sms.get_vendor") as get_vendor:
        get_vendor.return_value.send.return_value = SendResult(vendor="twilio", vendor_message_id="SM123")
        with sentry_sdk.isolation_scope():
            DeliveryChannel.SMS.send_otp(to=to_python(TO), code=CODE)
            sentry_sdk.capture_message(f"something failed later, code {CODE}")

    (event,) = sentry_events
    assert CODE not in json.dumps(event, default=str)


def test_events_of_a_send_the_limits_block_leave_out_the_code(sentry_events, config):
    config.SMS_NUMBER_HOURLY_LIMIT = 0
    with mock.patch("sms.get_vendor"), sentry_sdk.isolation_scope():
        try:
            DeliveryChannel.SMS.send_otp(to=to_python(TO), code=CODE)
        except SendRateLimitedError as e:
            sentry_sdk.capture_exception(e)

    assert sentry_events
    for event in sentry_events:
        assert CODE not in json.dumps(event, default=str)


def test_codes_are_filtered_from_any_shape_of_event():
    """Values of any type pass through; only strings are changed. Keys are left alone, as Sentry's keys are names."""
    event = {
        "tuple": (f"a {CODE}", 1, None, 2.5, True),
        "nested": [{"inner": [f"{CODE}"]}],
        CODE: "key",
    }
    with sentry_sdk.isolation_scope():
        keep_out_of_sentry(CODE)
        filtered = filter_codes(event)

    assert filtered == {
        "tuple": ["a [Filtered]", 1, None, 2.5, True],
        "nested": [{"inner": ["[Filtered]"]}],
        CODE: "key",
    }


def test_codes_are_not_filtered_in_a_later_request_whose_scope_reuses_the_memory():
    """Python reuses the id() of a freed object, so a later request's scope can have the id of an earlier one."""
    with sentry_sdk.isolation_scope():
        keep_out_of_sentry(CODE)
    for _ in range(20):
        with sentry_sdk.isolation_scope():
            assert filter_codes({"message": f"code {CODE}"}) == {"message": f"code {CODE}"}
