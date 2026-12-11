from unittest import mock

import pytest
from phonenumber_field.phonenumber import to_python

from delivery.base import SendResult
from sms import send_sms
from sms.base import SmsMessage
from sms.limits import mask


@pytest.fixture
def get_vendor():
    with mock.patch("sms.get_vendor") as get_vendor:
        yield get_vendor


def test_sends_via_the_configured_vendor(get_vendor, settings):
    settings.SMS_DEFAULT_VENDOR = "twilio"
    get_vendor.return_value.send.return_value = SendResult(vendor="twilio", vendor_message_id="SM123")
    to = to_python("+265991234567")

    result = send_sms(to, "hi")

    get_vendor.assert_called_once_with("twilio")
    get_vendor.return_value.send.assert_called_once_with(SmsMessage(to=to, body="hi"))
    assert result == SendResult(vendor="twilio", vendor_message_id="SM123")


def test_console_vendor_logs_instead_of_sending(settings, caplog):
    settings.SMS_DEFAULT_VENDOR = "console"
    to = to_python("+265991234567")

    with caplog.at_level("INFO", logger="sms.vendors.console"):
        result = send_sms(to, "Your code is 123456")

    assert result == SendResult(vendor="console", vendor_message_id=None)
    assert "Your code is 123456" in caplog.text


def test_mask_keeps_the_country_and_last_three_digits():
    assert mask(to_python("+265991234567")) == "+265 …567"
    assert mask(to_python("garbage")) == "an unparseable number"
