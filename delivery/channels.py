"""Sends messages to a phone number. Every message gets the same checks and every channel raises the same errors;
only the send itself differs."""

import logging
from enum import StrEnum

from phonenumber_field.phonenumber import PhoneNumber

from delivery.base import CountryNotSupportedError, CountryRateLimitedError, SendRateLimitedError, SendResult
from sms import send_sms
from sms.limits import (
    hit_country_limit,
    hit_number_limit,
    is_country_supported,
    mask,
)
from users.const import TEST_NUMBER_PREFIX

logger = logging.getLogger(__name__)


class DeliveryChannel(StrEnum):
    """A way to deliver a message to a phone number."""

    SMS = "sms"

    def send_otp(self, to: PhoneNumber, code: str) -> SendResult:
        """Send `code` to `to`, unless it is a test number. Raises CountryNotSupportedError or
        SendRateLimitedError if it may not be sent, and the vendor's SendError if the vendor fails."""
        result = self._send(to=to, body=otp_sms_body(code))
        if not result.skipped:
            logger.info("OTP sent to %s by %s via %s, id %s", mask(to), self, result.vendor, result.vendor_message_id)
        return result

    def _send(self, to: PhoneNumber, body: str) -> SendResult:
        """Every message goes through here, so every message gets the test-number skip and the send checks.
        Only the match below differs by channel."""
        if is_test_number(to):
            return SendResult(vendor=None, vendor_message_id=None, skipped=True)
        check_send_allowed(to=to, channel=self)

        match self:
            case DeliveryChannel.SMS:
                return send_sms(to=to, body=body)
            case _:
                raise NotImplementedError(f"No send implemented for channel {self}")


def otp_sms_body(code: str) -> str:
    return f"Your verification token from CommCare Connect is {code}"


def is_test_number(to: PhoneNumber) -> bool:
    """Numbers starting with TEST_NUMBER_PREFIX are never sent anything."""
    return (to.raw_input or "").startswith(TEST_NUMBER_PREFIX)


def check_send_allowed(to: PhoneNumber, channel: DeliveryChannel):
    """Raise if a message may not go to this number now. Counts one send against the number and country limits."""
    if not is_country_supported(to):
        logger.warning("%s to %s blocked: country not supported", channel, mask(to))
        raise CountryNotSupportedError(to.country_code)

    if exceeded := hit_number_limit(number=to, channel=channel):
        raise SendRateLimitedError(exceeded.retry_after_seconds)
    if exceeded := hit_country_limit(scope=channel, number=to):
        raise CountryRateLimitedError(exceeded.retry_after_seconds)
