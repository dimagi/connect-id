"""Sends one-time codes by WhatsApp, with the OTP template through Meta's Cloud API.

Only the send: the checks, the limits and the logging every channel shares are in delivery.channels.
"""

import requests
from django.conf import settings
from phonenumber_field.phonenumber import PhoneNumber

from delivery.base import SendError, SendResult

VENDOR = "whatsapp"
GRAPH_API_URL = "https://graph.facebook.com"
# Connect and read timeouts. Kept well under gunicorn's 30-second worker timeout, so a slow Meta gives
# WHATSAPP_UNAVAILABLE rather than a killed worker.
TIMEOUT_SECONDS = (5, 15)


def send_otp(to: PhoneNumber, code: str) -> SendResult:
    """Send the OTP template to `to`. Raises SendError, with Meta's error code if it gave one."""
    url = f"{GRAPH_API_URL}/{settings.WHATSAPP_API_VERSION}/{settings.WHATSAPP_PHONE_NUMBER_ID}/messages"
    # The template has one parameter, {{1}} in its body: the code.
    payload = {
        "messaging_product": "whatsapp",
        "recipient_type": "individual",
        "to": to.as_e164,
        "type": "template",
        "template": {
            "name": settings.WHATSAPP_OTP_TEMPLATE_NAME,
            "language": {"code": settings.WHATSAPP_OTP_TEMPLATE_LANGUAGE},
            "components": [
                {"type": "body", "parameters": [{"type": "text", "text": code}]},
            ],
        },
    }
    try:
        response = requests.post(
            url,
            json=payload,
            headers={"Authorization": f"Bearer {settings.WHATSAPP_ACCESS_TOKEN}"},
            timeout=TIMEOUT_SECONDS,
        )
    except requests.RequestException as e:
        # The exception's name only: its text can hold the request URL.
        raise SendError(vendor=VENDOR, message=type(e).__name__) from e

    if not response.ok:
        raise _meta_error(response)
    try:
        message_id = response.json()["messages"][0]["id"]
    except (ValueError, KeyError, IndexError, TypeError) as e:
        # Not the body: Meta's reply holds the recipient's full number.
        raise SendError(vendor=VENDOR, message="No message ID in Meta's response") from e
    return SendResult(vendor=VENDOR, vendor_message_id=message_id)


def _meta_error(response: requests.Response) -> SendError:
    """The SendError for a reply Meta refused the message with, carrying Meta's error code if it gave one."""
    try:
        error = response.json()["error"]
    except (ValueError, KeyError, TypeError):
        error = None
    if not isinstance(error, dict):
        error = {}
    code_from_meta = error.get("code")
    return SendError(
        vendor=VENDOR,
        message=error.get("message", f"HTTP {response.status_code}"),
        vendor_error_code=str(code_from_meta) if code_from_meta is not None else None,
    )
