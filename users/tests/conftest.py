"""Fixtures for the phone OTP endpoints, send_session_otp and validate_phone."""

from unittest import mock

import pytest

from delivery.base import SendResult
from users.models import PhoneDevice, SessionPhoneDevice

PHONE = "+265991234567"


@pytest.fixture
def sendable_number(user, valid_token, config):
    """Give the user and the session a number codes can be sent to."""
    config.SMS_SUPPORTED_COUNTRY_CODES = ""
    user.phone_number = PHONE
    user.save()
    valid_token.phone_number = PHONE
    valid_token.save()


@pytest.fixture(params=["send_session_otp", "validate_phone"])
def endpoint(request, sendable_number, user, valid_token):
    """Each endpoint, with its client and a way to get the OTP device it sends from."""
    if request.param == "send_session_otp":
        return {
            "url": "/users/send_session_otp",
            "client": request.getfixturevalue("authed_client_token"),
            "device": lambda: SessionPhoneDevice.objects.get(session=valid_token),
        }
    return {
        "url": "/users/validate_phone",
        "client": request.getfixturevalue("auth_device"),
        "device": lambda: PhoneDevice.objects.get(user=user),
    }


@pytest.fixture
def send_sms():
    with mock.patch("delivery.channels.send_sms") as send_sms:
        send_sms.return_value = SendResult(vendor="twilio", vendor_message_id="SM123")
        yield send_sms
