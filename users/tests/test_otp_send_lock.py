"""The OTP send is reserved under the device's row lock and made after it is released, so a slow vendor doesn't
hold the lock. A failed send is undone."""

import threading
from datetime import timedelta
from smtplib import SMTPException
from unittest import mock

import pytest
from django.db import connection, transaction
from django.utils.timezone import now

from delivery.base import SendError
from users.factories import UserEmailOTPDeviceFactory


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

    def test_failed_send_keeps_the_old_code_when_a_new_one_was_made(self, endpoint, send_sms):
        """A failed send must not take away the code the user already has.

        When the current code expires within 5 minutes, a resend makes a new code, saves it and clears the
        wrong-guess count, all before the vendor is called. If the vendor then fails, the new code never reached
        the user, so the undo must put back the old code, its expiry and its wrong-guess count. Otherwise the user
        is left holding a code that no longer verifies.
        """
        # The user has a code that expires in 2 minutes and has had one wrong guess.
        _post(endpoint)
        device = endpoint["device"]()
        device.valid_until = now() + timedelta(minutes=2)
        device.failed_verifications = 1
        device.save()
        old_code = device.token
        before = {field: getattr(device, field) for field in device._SEND_STATE_FIELDS}

        # They ask for a resend, and the vendor fails.
        sent_bodies = []

        def vendor_fails(**kwargs):
            sent_bodies.append(kwargs["body"])
            raise SendError(vendor="twilio", message="account suspended")

        send_sms.side_effect = vendor_fails

        with pytest.raises(SendError):
            _post(endpoint)

        # A new code was made for the resend. Without this, the test would not exercise the undo of the code.
        assert old_code not in sent_bodies[0]

        # The old code, its expiry and its wrong-guess count are back, and no cooldown was started.
        device = endpoint["device"]()
        assert {field: getattr(device, field) for field in device._SEND_STATE_FIELDS} == before

        # So the code the user already has still works.
        assert device.verify_token(old_code)

    def test_failed_send_keeps_a_newer_reservation(self, endpoint, send_sms):
        """If another send was reserved meanwhile, undoing this one must not wipe it out."""
        newer = {}

        def newer_send_reserved(**kwargs):
            device = endpoint["device"]()
            newer.update(otp_last_sent=now() + timedelta(seconds=1), token=device.token, attempts=device.attempts + 1)
            type(device).objects.filter(pk=device.pk).update(**newer)
            raise RuntimeError("vendor down")

        send_sms.side_effect = newer_send_reserved

        with pytest.raises(RuntimeError):
            _post(endpoint)

        device = endpoint["device"]()
        assert {field: getattr(device, field) for field in newer} == newer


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


@pytest.mark.django_db(transaction=True)
def test_the_row_lock_is_released_before_the_vendor_is_called(endpoint, send_sms):
    """Another connection can lock the device's row while the vendor is being called."""
    locked = []
    errors = []

    def lock_from_another_connection():
        # Any error is recorded: one raised in a thread would otherwise be lost and the test would pass.
        try:
            device = endpoint["device"]()
            with transaction.atomic():
                type(device).objects.select_for_update(nowait=True).get(pk=device.pk)
            locked.append(True)
        except Exception as e:
            errors.append(e)
        finally:
            connection.close()

    def send(**kwargs):
        thread = threading.Thread(target=lock_from_another_connection)
        thread.start()
        thread.join()
        return mock.DEFAULT

    send_sms.side_effect = send

    assert _post(endpoint).status_code == 200
    assert send_sms.called
    assert errors == []
    assert locked == [True]


@pytest.mark.django_db
class TestFailedEmailSend:
    """Email OTPs are reserved and undone the same way as phone OTPs."""

    def test_failed_send_leaves_the_device_as_it_was_and_starts_no_cooldown(self):
        device = UserEmailOTPDeviceFactory(otp_last_sent=now() - timedelta(minutes=5), attempts=1)
        device.valid_until = now() + timedelta(minutes=30)
        device.save()
        before = {field: getattr(device, field) for field in device._SEND_STATE_FIELDS}

        with mock.patch("users.email_utils.send_mail", side_effect=SMTPException("mail server down")):
            with pytest.raises(SMTPException):
                device.generate_challenge()

        device.refresh_from_db()
        assert {field: getattr(device, field) for field in device._SEND_STATE_FIELDS} == before

        with mock.patch("users.email_utils.send_mail") as send_mail:
            device.generate_challenge()
        send_mail.assert_called_once()

    def test_failed_send_leaves_the_device_matching_its_row_when_the_row_changed(self):
        """When the undo is skipped because the row changed, the in-memory device takes the row's values."""
        device = UserEmailOTPDeviceFactory(otp_last_sent=now() - timedelta(minutes=5), attempts=1)
        device.valid_until = now() + timedelta(minutes=30)
        device.save()

        def guessed_then_failed(*args, **kwargs):
            assert not type(device).objects.get(pk=device.pk).verify_token("000000")
            raise SMTPException("mail server down")

        with mock.patch("users.email_utils.send_mail", side_effect=guessed_then_failed):
            with pytest.raises(SMTPException):
                device.generate_challenge()

        row = type(device).objects.get(pk=device.pk)
        assert {field: getattr(device, field) for field in device._SEND_STATE_FIELDS} == {
            field: getattr(row, field) for field in device._SEND_STATE_FIELDS
        }
