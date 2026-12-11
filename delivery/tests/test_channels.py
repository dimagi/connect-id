"""The checks every channel makes before it sends a code: test numbers, supported countries and the send limits.
The vendor is mocked; nothing leaves the test."""

from unittest import mock

import pytest
from phonenumber_field.phonenumber import to_python

from delivery.base import (
    CountryNotSupportedError,
    CountryRateLimitedError,
    SendError,
    SendRateLimitedError,
    SendResult,
)
from delivery.channels import DeliveryChannel
from users.const import TEST_NUMBER_PREFIX


@pytest.fixture
def get_vendor():
    with mock.patch("sms.get_vendor") as get_vendor:
        get_vendor.return_value.send.return_value = SendResult(vendor="twilio", vendor_message_id="SM123")
        yield get_vendor


def _send(to):
    return DeliveryChannel.SMS.send_otp(to=to, code="482915")


def test_sms_sends_the_otp_text(get_vendor):
    to = to_python("+265991234567")

    result = _send(to)

    (message,) = get_vendor.return_value.send.call_args.args
    assert message.to == to
    assert message.body == "Your verification token from commcare connect is 482915"
    assert result == SendResult(vendor="twilio", vendor_message_id="SM123")


def test_test_numbers_are_skipped_without_building_a_vendor(get_vendor):
    result = _send(to_python(TEST_NUMBER_PREFIX + "1234567"))

    assert result == SendResult(vendor=None, vendor_message_id=None, skipped=True)
    get_vendor.assert_not_called()


def test_unparseable_number_is_not_treated_as_a_test_number(get_vendor, settings, config):
    settings.SMS_DEFAULT_VENDOR = "twilio"
    config.SMS_SUPPORTED_COUNTRY_CODES = ""
    _send(to_python("garbage"))

    get_vendor.assert_called_once_with("twilio")


def test_number_outside_supported_countries_is_not_sent(get_vendor, config):
    config.SMS_SUPPORTED_COUNTRY_CODES = "265"

    with pytest.raises(CountryNotSupportedError):
        _send(to_python("+258821234567"))

    get_vendor.assert_not_called()


def test_number_in_supported_countries_is_sent(get_vendor, config):
    config.SMS_SUPPORTED_COUNTRY_CODES = "265"

    _send(to_python("+265991234567"))

    get_vendor.return_value.send.assert_called_once()


def test_supported_country_codes_may_have_spaces(get_vendor, config):
    config.SMS_SUPPORTED_COUNTRY_CODES = "265, 258"

    _send(to_python("+258821234567"))

    get_vendor.return_value.send.assert_called_once()


def test_sends_to_one_number_are_capped(get_vendor, config):
    config.SMS_NUMBER_HOURLY_LIMIT = 2
    to = to_python("+265991234567")
    _send(to)
    _send(to)

    with pytest.raises(SendRateLimitedError) as exc_info:
        _send(to)

    assert exc_info.value.retry_after_seconds > 0
    assert get_vendor.return_value.send.call_count == 2


def test_sends_to_one_country_are_capped_and_reported_once(get_vendor, config, caplog):
    config.PHONE_COUNTRY_HOURLY_LIMIT = 1
    _send(to_python("+265991234567"))

    for number in ["+265991234568", "+265991234569"]:
        with pytest.raises(SendRateLimitedError):
            _send(to_python(number))
    _send(to_python("+258821234567"))

    assert get_vendor.return_value.send.call_count == 2
    reports = [r for r in caplog.records if r.levelname == "ERROR"]
    assert [r.getMessage() for r in reports] == [
        "rate_limit_reached scope=sms kind=country country_code=265 window_seconds=3600 max_count=1"
    ]
    blocks = [r for r in caplog.records if r.getMessage().startswith("rate_limit_blocked scope=sms kind=country")]
    assert len(blocks) == 2


def test_nearing_a_country_limit_is_reported_once(get_vendor, config, caplog):
    config.PHONE_COUNTRY_HOURLY_LIMIT = 5
    config.RATE_LIMIT_WARN_FRACTION = 0.6
    for number in ["+265991234561", "+265991234562", "+265991234563", "+265991234564"]:
        _send(to_python(number))

    reports = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert reports == [
        "rate_limit_approaching scope=sms kind=country country_code=265 window_seconds=3600 max_count=5 count=3"
    ]


def test_blocks_on_one_number_are_logged_without_the_number(get_vendor, config, caplog):
    config.SMS_NUMBER_HOURLY_LIMIT = 1
    to = to_python("+265991234567")
    _send(to)

    with pytest.raises(SendRateLimitedError):
        _send(to)

    (block,) = (r for r in caplog.records if r.getMessage().startswith("rate_limit_blocked"))
    assert block.levelname == "WARNING"
    assert (
        "kind=number country_code=265 number_ending=567 window_seconds=3600 max_count=1 count=2" in block.getMessage()
    )
    assert "991234567" not in caplog.text


def test_test_numbers_are_not_limited(get_vendor, config):
    config.SMS_SUPPORTED_COUNTRY_CODES = "265"
    config.PHONE_COUNTRY_HOURLY_LIMIT = 0

    result = _send(to_python(TEST_NUMBER_PREFIX + "1234567"))

    assert result.skipped


def test_country_block_leaves_the_number_limit(get_vendor, config):
    """A send the country limit blocks isn't sent, so it mustn't use up the number's own limit."""
    config.PHONE_COUNTRY_HOURLY_LIMIT = 1
    config.SMS_NUMBER_HOURLY_LIMIT = 1
    _send(to_python("+265991111111"))
    for _ in range(3):
        with pytest.raises(CountryRateLimitedError):
            _send(to_python("+265991234567"))

    config.PHONE_COUNTRY_HOURLY_LIMIT = 10
    _send(to_python("+265991234567"))

    assert get_vendor.return_value.send.call_count == 2


def test_failed_send_takes_back_the_number_and_country_counts(get_vendor, config):
    config.SMS_NUMBER_HOURLY_LIMIT = 1
    config.PHONE_COUNTRY_HOURLY_LIMIT = 1
    to = to_python("+265991234567")
    get_vendor.return_value.send.side_effect = SendError(vendor="twilio", message="account suspended")
    with pytest.raises(SendError):
        _send(to)

    get_vendor.return_value.send.side_effect = None
    assert _send(to).vendor_message_id == "SM123"


def test_number_block_leaves_the_country_limit(get_vendor, config):
    """A send the number limit blocks isn't sent, so it mustn't use up the country's limit either."""
    config.SMS_NUMBER_HOURLY_LIMIT = 1
    config.PHONE_COUNTRY_HOURLY_LIMIT = 2
    to = to_python("+265991234567")
    _send(to)
    for _ in range(3):
        with pytest.raises(SendRateLimitedError) as exc_info:
            _send(to)
        assert not isinstance(exc_info.value, CountryRateLimitedError)

    _send(to_python("+265991111111"))

    assert get_vendor.return_value.send.call_count == 2


def test_failed_send_is_logged_without_the_number_or_the_vendor_message(get_vendor, caplog):
    get_vendor.return_value.send.side_effect = SendError(
        vendor="twilio", message="To number +265991234567 is invalid", vendor_error_code="21211"
    )

    with pytest.raises(SendError):
        _send(to_python("+265991234567"))

    (failure,) = (r for r in caplog.records if r.levelname == "ERROR")
    assert failure.getMessage() == "OTP to +265 …567 by sms failed: SendError vendor_error_code=21211"
    assert "991234567" not in caplog.text
    assert "is invalid" not in caplog.text


class TestWhatsApp:
    """WhatsApp makes the same checks and raises the same errors as SMS; only the send differs."""

    TO = to_python("+265991234567")

    def _send(self, to=None):
        return DeliveryChannel.WHATSAPP.send_otp(to=to or self.TO, code="482915")

    def test_sends_the_code(self, whatsapp_settings, meta_api):
        assert self._send().vendor_message_id == "wamid.1"
        assert meta_api.call_args.kwargs["json"]["template"]["components"][0]["parameters"][0]["text"] == "482915"

    def test_test_numbers_are_skipped(self, whatsapp_settings, meta_api):
        result = self._send(to_python(TEST_NUMBER_PREFIX + "1234567"))

        assert result == SendResult(vendor=None, vendor_message_id=None, skipped=True)
        meta_api.assert_not_called()

    def test_unconfigured_raises_without_sending_or_counting(self, settings, meta_api, config, caplog):
        settings.WHATSAPP_CONFIGURED = False
        config.SMS_NUMBER_HOURLY_LIMIT = 1

        with pytest.raises(SendError):
            self._send()

        meta_api.assert_not_called()
        assert "OTP by whatsapp requested, but its settings are missing" in caplog.text
        with mock.patch("sms.get_vendor"):
            _send(self.TO)  # the number limit is untouched

    def test_unsupported_country_is_not_sent(self, whatsapp_settings, meta_api, config):
        config.SMS_SUPPORTED_COUNTRY_CODES = "258"

        with pytest.raises(CountryNotSupportedError):
            self._send()

        meta_api.assert_not_called()

    def test_number_limit_is_shared_with_sms(self, whatsapp_settings, meta_api, get_vendor, config):
        config.SMS_NUMBER_HOURLY_LIMIT = 1
        _send(self.TO)

        with pytest.raises(SendRateLimitedError):
            self._send()

        meta_api.assert_not_called()

    def test_number_limit_blocks_are_logged_with_the_channel(self, whatsapp_settings, meta_api, config, caplog):
        config.SMS_NUMBER_HOURLY_LIMIT = 0

        with pytest.raises(SendRateLimitedError):
            self._send()

        assert "rate_limit_blocked scope=whatsapp kind=number" in caplog.text

    def test_country_limit_is_counted_apart_from_sms(self, whatsapp_settings, meta_api, get_vendor, config):
        config.PHONE_COUNTRY_HOURLY_LIMIT = 1
        _send(to_python("+265991111111"))

        self._send()
        with pytest.raises(CountryRateLimitedError):
            self._send(to_python("+265992222222"))

        assert meta_api.call_count == 1

    def test_country_limit_leaves_the_number_limit_for_sms(self, whatsapp_settings, meta_api, get_vendor, config):
        config.PHONE_COUNTRY_HOURLY_LIMIT = 1
        config.SMS_NUMBER_HOURLY_LIMIT = 1
        self._send(to_python("+265991111111"))
        for _ in range(3):
            with pytest.raises(CountryRateLimitedError):
                self._send()

        _send(self.TO)

        get_vendor.return_value.send.assert_called_once()

    @pytest.mark.parametrize("failure", ["rejected", "unexpected"])
    def test_failed_send_takes_back_the_counts(self, whatsapp_settings, meta_api, meta_reply, config, failure):
        config.SMS_NUMBER_HOURLY_LIMIT = 1
        config.PHONE_COUNTRY_HOURLY_LIMIT = 1
        if failure == "rejected":
            meta_api.return_value = meta_reply(status_code=400, body={"error": {"message": "no", "code": 131048}})
            expected = SendError
        else:
            meta_api.side_effect = RuntimeError("unexpected")
            expected = RuntimeError
        with pytest.raises(expected):
            self._send()

        meta_api.side_effect = None
        meta_api.return_value = meta_reply(body={"messages": [{"id": "wamid.2"}]})
        assert self._send().vendor_message_id == "wamid.2"

    def test_failure_is_logged_with_metas_code_and_without_the_number(
        self, whatsapp_settings, meta_api, meta_reply, caplog
    ):
        meta_api.return_value = meta_reply(status_code=400, body={"error": {"message": "no", "code": 131048}})

        with pytest.raises(SendError):
            self._send()

        assert "OTP to +265 …567 by whatsapp failed: SendError vendor_error_code=131048" in caplog.text
        assert "991234567" not in caplog.text
