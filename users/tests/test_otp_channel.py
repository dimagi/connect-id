"""The `channel` parameter of send_session_otp and validate_phone: SMS by default, or WhatsApp.

The contract is the one in the mobile tech spec (CCCT-3032): the app sends {"channel": "sms" | "whatsapp"}, or no
body at all when the whatsapp_otp toggle is off. Meta, Twilio and Connect are mocked; nothing leaves the test.
How Meta's replies are read is tested in whatsapp/tests/test_send.py.
"""

from datetime import timedelta
from unittest import mock

import pytest
from django.urls import reverse
from django.utils.timezone import now
from waffle.testutils import override_switch

from delivery.base import SendError, SendResult
from flags.const import WHATSAPP_OTP
from flags.factories import SwitchFactory
from test_utils.decorators import skip_app_integrity_check
from users.const import ErrorCodes
from users.models import PhoneDevice
from users.tests.conftest import PHONE


@pytest.fixture
def whatsapp_on(whatsapp_settings):
    with override_switch(WHATSAPP_OTP, active=True):
        yield


@pytest.fixture
def send_whatsapp_otp():
    with mock.patch("whatsapp.send_otp") as send_whatsapp_otp:
        send_whatsapp_otp.return_value = SendResult(vendor="whatsapp", vendor_message_id="wamid.1")
        yield send_whatsapp_otp


def _post(endpoint, data=None):
    return endpoint["client"].post(endpoint["url"], data=data, format="json" if data is not None else None)


@pytest.mark.django_db
class TestSms:
    @pytest.mark.parametrize(
        "data",
        [None, {"channel": ""}, {"channel": None}, {"channel": "sms"}],
        ids=["no body", "empty", "null", "sms"],
    )
    def test_sends_sms(self, endpoint, data, send_sms, send_whatsapp_otp):
        """Older apps, and the app with the toggle off, send no body at all."""
        response = _post(endpoint, data)

        assert response.status_code == 200
        assert response.json() == {"channel": "sms"}
        send_sms.assert_called_once()
        send_whatsapp_otp.assert_not_called()

    @pytest.mark.parametrize("channel", ["telegram", "SMS", 0, []])
    def test_unknown_channel_is_refused(self, endpoint, channel, send_sms):
        response = _post(endpoint, {"channel": channel})

        assert response.status_code == 400
        assert response.json() == {"error_code": ErrorCodes.INVALID_DATA}
        send_sms.assert_not_called()

    def test_body_that_is_not_an_object_is_refused(self, endpoint, send_sms):
        response = _post(endpoint, ["whatsapp"])

        assert response.status_code == 400
        assert response.json() == {"error_code": ErrorCodes.INVALID_DATA}
        send_sms.assert_not_called()

    def test_sms_send_failure_is_not_a_whatsapp_error(self, endpoint, send_sms):
        """The WhatsApp error codes are for WhatsApp only. A failed SMS send is raised as before."""
        send_sms.side_effect = SendError(vendor="twilio", message="account suspended")

        with pytest.raises(SendError):
            _post(endpoint, {"channel": "sms"})

    @pytest.mark.parametrize(
        "body, content_type",
        [("{not json", "application/json"), ("channel=whatsapp", "text/plain")],
        ids=["malformed json", "unsupported type"],
    )
    def test_unreadable_body_is_refused(self, endpoint, body, content_type, send_sms):
        response = endpoint["client"].post(endpoint["url"], data=body, content_type=content_type)

        assert response.status_code == 400
        assert response.json() == {"error_code": ErrorCodes.INVALID_DATA}
        send_sms.assert_not_called()


@pytest.mark.django_db
class TestWhatsApp:
    def test_sends_the_devices_code(self, endpoint, whatsapp_on, send_sms, send_whatsapp_otp):
        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 200
        assert response.json() == {"channel": "whatsapp"}
        device = endpoint["device"]()
        send_whatsapp_otp.assert_called_once_with(to=device.phone_number, code=device.token)
        send_sms.assert_not_called()

    def test_reaches_meta(self, endpoint, whatsapp_on, meta_api):
        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 200
        meta_api.assert_called_once()

    def test_resend_inside_the_cooldown_reports_the_wait(self, endpoint, whatsapp_on, send_whatsapp_otp):
        _post(endpoint, {"channel": "whatsapp"})

        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 429
        assert response.json()["error_code"] == ErrorCodes.RATE_LIMITED
        assert response.json()["retry_after_seconds"] > 0
        assert send_whatsapp_otp.call_count == 1

    def test_cooldown_is_shared_with_sms(self, endpoint, whatsapp_on, send_sms, send_whatsapp_otp):
        """Switching channel doesn't let the app send faster than the resend timer allows."""
        _post(endpoint, {"channel": "whatsapp"})

        response = _post(endpoint, {"channel": "sms"})

        assert response.status_code == 429
        send_sms.assert_not_called()

    def test_switching_channel_after_the_cooldown_resends_the_same_code(
        self, endpoint, whatsapp_on, send_sms, send_whatsapp_otp
    ):
        _post(endpoint, {"channel": "sms"})
        device = endpoint["device"]()
        device.otp_last_sent = now() - timedelta(minutes=2)
        device.save()

        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 200
        send_whatsapp_otp.assert_called_once_with(to=device.phone_number, code=device.token)

    def test_unsupported_country_is_refused(self, endpoint, whatsapp_on, meta_api, config):
        config.SMS_SUPPORTED_COUNTRY_CODES = "258"

        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 403
        assert response.json() == {"error_code": ErrorCodes.UNSUPPORTED_COUNTRY}
        meta_api.assert_not_called()

    def test_country_limit_offers_sms(self, endpoint, whatsapp_on, meta_api, config):
        """A WhatsApp-only limit: SMS may still have room, so the app should offer it rather than wait."""
        config.PHONE_COUNTRY_HOURLY_LIMIT = 0

        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 503
        assert response.json() == {"error_code": ErrorCodes.WHATSAPP_UNAVAILABLE}
        meta_api.assert_not_called()


@pytest.mark.django_db
class TestWhatsAppSwitchedOff:
    """The app read the toggle as on, then it was turned off: WHATSAPP_SEND_FAILED."""

    @override_switch(WHATSAPP_OTP, active=False)
    def test_refused_with_send_failed(self, endpoint, whatsapp_settings, meta_api, send_sms):
        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 422
        assert response.json() == {"error_code": ErrorCodes.WHATSAPP_SEND_FAILED}
        meta_api.assert_not_called()
        send_sms.assert_not_called()

    def test_refused_when_the_switch_does_not_exist(self, endpoint, whatsapp_settings, meta_api):
        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 422
        assert response.json() == {"error_code": ErrorCodes.WHATSAPP_SEND_FAILED}
        meta_api.assert_not_called()


@pytest.mark.django_db
class TestWhatsAppUnavailable:
    """WhatsApp isn't configured, or Meta didn't take the message: WHATSAPP_UNAVAILABLE, and SMS still works."""

    @pytest.mark.usefixtures("whatsapp_on")
    def test_unconfigured(self, endpoint, whatsapp_settings, meta_api, send_sms):
        whatsapp_settings.WHATSAPP_CONFIGURED = False

        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 503
        assert response.json() == {"error_code": ErrorCodes.WHATSAPP_UNAVAILABLE}
        meta_api.assert_not_called()
        send_sms.assert_not_called()

    @pytest.mark.usefixtures("whatsapp_on")
    def test_meta_rejects_the_message(self, endpoint, meta_api, meta_reply, send_sms, caplog):
        # The business portfolio is over its messaging limit.
        meta_api.return_value = meta_reply(
            status_code=400, body={"error": {"message": "Spam rate limit hit", "code": 131048}}
        )

        response = _post(endpoint, {"channel": "whatsapp"})

        assert response.status_code == 503
        assert response.json() == {"error_code": ErrorCodes.WHATSAPP_UNAVAILABLE}
        # Meta's code is logged, not returned.
        assert "vendor_error_code=131048" in caplog.text
        # ConnectID never falls back to SMS by itself.
        send_sms.assert_not_called()

    def test_sms_may_follow_at_once(self, endpoint, whatsapp_on, send_sms, send_whatsapp_otp):
        """A failed send starts no resend cooldown, so the app's "Send by SMS" works straight away."""
        send_whatsapp_otp.side_effect = SendError(vendor="whatsapp", message="rejected", vendor_error_code="131048")
        assert _post(endpoint, {"channel": "whatsapp"}).status_code == 503

        response = _post(endpoint, {"channel": "sms"})

        assert response.status_code == 200
        send_sms.assert_called_once()


@pytest.mark.django_db
@pytest.mark.usefixtures("sendable_number")
class TestUserOtpLimit:
    @pytest.mark.usefixtures("whatsapp_on", "send_whatsapp_otp")
    def test_whatsapp_and_sms_share_the_user_limit(self, auth_device, user, config, send_sms):
        config.OTP_USER_HOURLY_LIMIT = 1
        response = auth_device.post("/users/validate_phone", data={"channel": "whatsapp"}, format="json")
        assert response.status_code == 200
        device = PhoneDevice.objects.get(user=user)
        device.otp_last_sent = now() - timedelta(hours=1)
        device.save()

        response = auth_device.post("/users/validate_phone", data={"channel": "sms"}, format="json")

        assert response.status_code == 429
        send_sms.assert_not_called()

    @pytest.mark.usefixtures("whatsapp_on")
    def test_failed_whatsapp_send_is_not_counted(self, auth_device, config, send_sms, send_whatsapp_otp):
        config.OTP_USER_HOURLY_LIMIT = 1
        send_whatsapp_otp.side_effect = SendError(vendor="whatsapp", message="rejected")

        response = auth_device.post("/users/validate_phone", data={"channel": "whatsapp"}, format="json")
        assert response.status_code == 503

        response = auth_device.post("/users/validate_phone")
        assert response.status_code == 200
        send_sms.assert_called_once()


@pytest.mark.django_db
@pytest.mark.usefixtures("sendable_number")
class TestConfirmWhatsAppCode:
    """confirm_session_otp and confirm_otp check a WhatsApp code exactly as an SMS one."""

    def test_session_code_validates_the_phone(self, valid_token, authed_client_token, whatsapp_on, send_whatsapp_otp):
        valid_token.is_phone_validated = False
        valid_token.save()
        authed_client_token.post("/users/send_session_otp", data={"channel": "whatsapp"}, format="json")
        code = send_whatsapp_otp.call_args.kwargs["code"]

        response = authed_client_token.post("/users/confirm_session_otp", data={"otp": code}, format="json")

        assert response.status_code == 200
        valid_token.refresh_from_db()
        assert valid_token.is_phone_validated

    def test_user_code_validates_the_phone(self, user, auth_device, whatsapp_on, send_whatsapp_otp):
        user.phone_validated = False
        user.save()
        auth_device.post("/users/validate_phone", data={"channel": "whatsapp"}, format="json")
        code = send_whatsapp_otp.call_args.kwargs["code"]

        response = auth_device.post("/users/confirm_otp", data={"token": code}, format="json")

        assert response.status_code == 200
        user.refresh_from_db()
        assert user.phone_validated


@pytest.mark.django_db
class TestToggleForTheApp:
    """The app reads whatsapp_otp from start_configuration (signup) and /toggles/ (Manage Profile)."""

    @pytest.fixture(autouse=True)
    def whatsapp_switch(self):
        SwitchFactory(name=WHATSAPP_OTP, active=True)
        with mock.patch("flags.utils.get_connect_toggles", return_value={}):
            yield

    def test_toggles_endpoint(self, client):
        response = client.get(reverse("toggles"))

        assert response.json()["toggles"][WHATSAPP_OTP]["active"] is True

    @skip_app_integrity_check
    def test_start_configuration(self, client):
        with mock.patch("users.models.ConfigurationSession.country_code", return_value="MW"):
            response = client.post(
                reverse("start_device_configuration"),
                data={"phone_number": PHONE, "gps_location": "1.2 3.4"},
                HTTP_CC_INTEGRITY_TOKEN="token",
                HTTP_CC_REQUEST_HASH="hash",
            )

        assert response.status_code == 200
        assert response.json()["toggles"][WHATSAPP_OTP]["active"] is True
