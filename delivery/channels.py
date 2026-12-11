"""Sends a one-time code to a phone number. Every channel makes the same checks and raises the same errors; only
the send itself differs."""

import logging
from enum import StrEnum

from django.conf import settings
from phonenumber_field.phonenumber import PhoneNumber

import whatsapp
from delivery.base import (
    CountryNotSupportedError,
    CountryRateLimitedError,
    SendError,
    SendRateLimitedError,
    SendResult,
)
from delivery.sentry import keep_out_of_sentry
from sms import send_sms
from sms.limits import (
    hit_country_limit,
    hit_number_limit,
    is_country_supported,
    mask,
    release_country_limit,
    release_number_limit,
)
from users.const import TEST_NUMBER_PREFIX

logger = logging.getLogger(__name__)


class DeliveryChannel(StrEnum):
    """A way to deliver a message to a phone number."""

    SMS = "sms"
    WHATSAPP = "whatsapp"

    @property
    def is_configured(self) -> bool:
        match self:
            case DeliveryChannel.SMS:
                return True
            case DeliveryChannel.WHATSAPP:
                return settings.WHATSAPP_CONFIGURED

    def send_otp(self, to: PhoneNumber, code: str) -> SendResult:
        """Send `code` to `to`, unless it is a test number. Raises CountryNotSupportedError or
        SendRateLimitedError if it may not be sent, and SendError if the channel isn't configured or the
        vendor fails."""
        if is_test_number(to):
            return SendResult(vendor=None, vendor_message_id=None, skipped=True)
        if not self.is_configured:
            logger.error("OTP by %s requested, but its settings are missing", self)
            raise SendError(vendor=self, message="not configured")
        # From here on the code is in local variables, which Sentry attaches to the events of this request.
        keep_out_of_sentry(code)
        check_send_allowed(to=to, channel=self)
        try:
            result = self._send(to=to, code=code)
        except Exception as e:
            # Nothing was sent, so it shouldn't count against the number or the country.
            release_send(to=to, channel=self)
            # Not the error's message: a vendor's can hold the full number.
            logger.error(
                "OTP to %s by %s failed: %s vendor_error_code=%s",
                mask(to),
                self,
                type(e).__name__,
                getattr(e, "vendor_error_code", None),
            )
            raise
        logger.info("OTP sent to %s by %s via %s, id %s", mask(to), self, result.vendor, result.vendor_message_id)
        return result

    def _send(self, to: PhoneNumber, code: str) -> SendResult:
        """The only part that differs by channel."""
        match self:
            case DeliveryChannel.SMS:
                return send_sms(to=to, body=otp_sms_body(code))
            case DeliveryChannel.WHATSAPP:
                return whatsapp.send_otp(to=to, code=code)


def otp_sms_body(code: str) -> str:
    return f"Your verification token from commcare connect is {code}"


def is_test_number(to: PhoneNumber) -> bool:
    """Numbers starting with TEST_NUMBER_PREFIX are never sent anything."""
    return (to.raw_input or "").startswith(TEST_NUMBER_PREFIX)


def check_send_allowed(to: PhoneNumber, channel: DeliveryChannel):
    """Raise if a code may not go to this number now. Counts one send against the number and country limits.

    The number limit is shared by every channel; each channel has its own country limit.
    """
    if not is_country_supported(to):
        logger.warning("%s to %s blocked: country not supported", channel, mask(to))
        raise CountryNotSupportedError(to.country_code)

    exceeded = hit_number_limit(number=to, channel=channel)
    if exceeded:
        raise SendRateLimitedError(exceeded.retry_after_seconds)
    exceeded = hit_country_limit(scope=channel, number=to)
    if exceeded:
        # Nothing will be sent, so it mustn't use up the number limit the other channels share.
        release_number_limit(to)
        raise CountryRateLimitedError(exceeded.retry_after_seconds)


def release_send(to: PhoneNumber, channel: DeliveryChannel):
    """Take back the counts made by check_send_allowed for a message that was then not sent."""
    release_number_limit(to)
    release_country_limit(scope=channel, number=to)
