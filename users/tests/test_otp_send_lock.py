"""The OTP send is reserved under the device's row lock and made after it is released, so a slow vendor doesn't
hold the lock. A failed send is undone."""

from datetime import timedelta
from unittest import mock

import pytest
from django.utils.timezone import now

from delivery.base import SendError


def _post(endpoint):
    return endpoint["client"].post(endpoint["url"])


@pytest.mark.django_db
class TestSendOutsideTheLock:
    def test_send_is_recorded_before_the_vendor_is_called(self, endpoint, send_sms):
        recorded = []
        send_sms.side_effect = lambda **kwargs: recorded.append(endpoint["device"]().otp_last_sent) or mock.DEFAULT

        assert _post(endpoint).status_code == 200

        assert recorded[0] is not None

    def test_failed_send_leaves_the_device_as_it_was(self, endpoint, send_sms):
        _post(endpoint)
        device = endpoint["device"]()
        device.otp_last_sent = now() - timedelta(minutes=5)
        device.save()
        before = {field: getattr(device, field) for field in device._SEND_STATE_FIELDS}
        send_sms.side_effect = SendError(vendor="twilio", message="account suspended")

        with pytest.raises(SendError):
            _post(endpoint)

        device = endpoint["device"]()
        assert {field: getattr(device, field) for field in device._SEND_STATE_FIELDS} == before

    def test_failed_send_keeps_a_newer_reservation(self, endpoint, send_sms):
        """If another send was reserved meanwhile, undoing this one must not wipe it out."""

        def newer_send_reserved(**kwargs):
            type(endpoint["device"]()).objects.filter(pk=endpoint["device"]().pk).update(
                otp_last_sent=now() + timedelta(seconds=1)
            )
            raise RuntimeError("vendor down")

        send_sms.side_effect = newer_send_reserved

        with pytest.raises(RuntimeError):
            _post(endpoint)

        assert endpoint["device"]().otp_last_sent is not None


def _ready_to_resend(endpoint):
    """Send a first code, then let its cooldown pass. The code stays valid, so the next send keeps it."""
    _post(endpoint)
    device = endpoint["device"]()
    device.otp_last_sent = now() - timedelta(minutes=5)
    device.save()
    return device.token


@pytest.mark.django_db
class TestFailedSendAfterAVerify:
    """A code checked while a send is in progress, before that send fails. Undoing the send must not undo the check."""

    def test_a_used_code_stays_used(self, endpoint, send_sms):
        code = _ready_to_resend(endpoint)

        def verified_then_failed(**kwargs):
            assert endpoint["device"]().verify_token(code)
            raise SendError(vendor="twilio", message="account suspended")

        send_sms.side_effect = verified_then_failed

        with pytest.raises(SendError):
            _post(endpoint)

        device = endpoint["device"]()
        assert device.token is None
        assert not device.verify_token(code)

    def test_wrong_guesses_are_still_counted(self, endpoint, send_sms):
        _ready_to_resend(endpoint)

        def guessed_then_failed(**kwargs):
            assert not endpoint["device"]().verify_token("000000")
            raise SendError(vendor="twilio", message="account suspended")

        send_sms.side_effect = guessed_then_failed

        with pytest.raises(SendError):
            _post(endpoint)

        assert endpoint["device"]().failed_verifications == 1

