"""How the WhatsApp send talks to Meta's Cloud API (mocked) and reads its replies. The checks and limits every
channel shares are tested in delivery/tests."""

import pytest
import requests
from phonenumber_field.phonenumber import to_python

from delivery.base import SendError, SendResult
from whatsapp import send_otp

TO = "+265991234567"


def test_sends_the_otp_template(whatsapp_settings, meta_api):
    result = send_otp(to=to_python(TO), code="123456")

    assert result == SendResult(vendor="whatsapp", vendor_message_id="wamid.1")
    meta_api.assert_called_once()
    assert meta_api.call_args.args[0] == "https://graph.facebook.com/v25.0/1234/messages"
    assert meta_api.call_args.kwargs["headers"] == {"Authorization": "Bearer token"}
    assert meta_api.call_args.kwargs["json"] == {
        "messaging_product": "whatsapp",
        "recipient_type": "individual",
        "to": TO,
        "type": "template",
        "template": {
            "name": "otp_code",
            "language": {"code": "en"},
            "components": [
                {"type": "body", "parameters": [{"type": "text", "text": "123456"}]},
            ],
        },
    }


def test_meta_rejection_raises_with_metas_error_code(whatsapp_settings, meta_api, meta_reply):
    meta_api.return_value = meta_reply(
        status_code=400, body={"error": {"message": "Spam rate limit hit", "code": 131048}}
    )

    with pytest.raises(SendError) as excinfo:
        send_otp(to=to_python(TO), code="123456")

    assert excinfo.value.vendor == "whatsapp"
    assert excinfo.value.vendor_error_code == "131048"
    assert "Spam rate limit hit" in str(excinfo.value)


def test_rejection_without_a_json_body_raises_without_a_code(whatsapp_settings, meta_api, meta_reply):
    meta_api.return_value = meta_reply(status_code=502, body=None)

    with pytest.raises(SendError) as excinfo:
        send_otp(to=to_python(TO), code="123456")

    assert excinfo.value.vendor_error_code is None
    assert "HTTP 502" in str(excinfo.value)


@pytest.mark.parametrize("error", [None, "Bad gateway", ["oops"]])
def test_error_that_is_not_an_object_raises_without_a_code(whatsapp_settings, meta_api, meta_reply, error):
    meta_api.return_value = meta_reply(status_code=502, body={"error": error})

    with pytest.raises(SendError) as excinfo:
        send_otp(to=to_python(TO), code="123456")

    assert excinfo.value.vendor_error_code is None


def test_network_error_raises_without_a_code(whatsapp_settings, meta_api):
    meta_api.side_effect = requests.Timeout("timed out")

    with pytest.raises(SendError) as excinfo:
        send_otp(to=to_python(TO), code="123456")

    assert excinfo.value.vendor_error_code is None
    assert str(excinfo.value) == "whatsapp: Timeout"


def test_success_without_a_message_id_raises_without_the_number(whatsapp_settings, meta_api, meta_reply):
    meta_api.return_value = meta_reply(
        status_code=200, body={"contacts": [{"input": TO, "wa_id": TO[1:]}], "messages": []}
    )

    with pytest.raises(SendError) as excinfo:
        send_otp(to=to_python(TO), code="123456")

    assert "No message ID" in str(excinfo.value)
    assert TO[1:] not in str(excinfo.value)
