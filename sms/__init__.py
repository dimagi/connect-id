from django.conf import settings
from phonenumber_field.phonenumber import PhoneNumber

from delivery.base import SendResult
from sms.base import SmsMessage
from sms.registry import get_vendor

__all__ = ["is_configured", "send_sms"]


def send_sms(to: PhoneNumber, body: str) -> SendResult:
    """Send an SMS through the default vendor. The checks and limits are the caller's: see delivery.channels."""
    # in future work the vendor will be determined based on the country code
    return get_vendor(settings.SMS_DEFAULT_VENDOR).send(SmsMessage(to=to, body=body))


def is_configured() -> bool:
    """True if the default vendor has an SMS_VENDORS entry with every value set."""
    config = settings.SMS_VENDORS.get(settings.SMS_DEFAULT_VENDOR)
    return config is not None and all(config.values())
