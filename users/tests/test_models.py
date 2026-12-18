import threading
from datetime import timedelta
from unittest import mock

import pytest
from django.contrib.auth.hashers import check_password
from django.db import IntegrityError, connection
from django.urls import reverse
from django.utils.timezone import now
from kombu.exceptions import OperationalError as KombuOperationalError

from delivery.base import CountryNotSupportedError, SendError, SendRateLimitedError
from users.const import CREDENTIAL_AWARDED_ACTION, MAX_OTP_BURN_COOLDOWN_HOURS, MAX_OTP_VERIFY_ATTEMPTS
from users.exceptions import RateLimitedError, UnsupportedCountryError
from users.factories import (
    ConfigurationSessionFactory,
    CredentialFactory,
    PhoneDeviceFactory,
    SessionEmailOTPDeviceFactory,
    SessionPhoneDeviceFactory,
    UserCredentialFactory,
    UserDeviceInfoFactory,
    UserEmailOTPDeviceFactory,
    UserFactory,
)
from users.models import SessionEmailOTPDevice, UserCredential, UserEmailOTPDevice


@pytest.mark.django_db
class TestUserDeviceInfo:
    def test_set_password_hashes(self):
        device_info = UserDeviceInfoFactory(raw_password="mypassword")
        assert device_info.password != "mypassword"
        assert check_password("mypassword", device_info.password)

    def test_check_password(self):
        device_info = UserDeviceInfoFactory(raw_password="mypassword")
        assert device_info.check_password("mypassword")
        assert not device_info.check_password("wrongpassword")

    def test_fields(self):
        device_info = UserDeviceInfoFactory()
        assert device_info.user is not None
        assert device_info.device == "Google Pixel 7"
        assert device_info.last_accessed is not None
        assert device_info.date_created is not None


@pytest.mark.django_db
class TestUserEmailOTPDevice:
    def test_email_unique_per_user(self):
        user = UserFactory()
        UserEmailOTPDevice.objects.create(user=user, email="a@b.com")
        with pytest.raises(IntegrityError):
            UserEmailOTPDevice.objects.create(user=user, email="a@b.com")


@pytest.mark.django_db
class TestSessionEmailOTPDevice:
    def test_email_unique_per_session(self):
        session = ConfigurationSessionFactory()
        SessionEmailOTPDevice.objects.create(session=session, email="a@b.com")
        with pytest.raises(IntegrityError):
            SessionEmailOTPDevice.objects.create(session=session, email="a@b.com")


@pytest.mark.django_db
class TestConfigurationSessionVerifiedEmail:
    def test_verified_email_defaults_to_none(self):
        session = ConfigurationSessionFactory()
        assert session.verified_email is None

    def test_verified_email_can_be_set(self):
        session = ConfigurationSessionFactory()
        session.verified_email = "user@example.com"
        session.save()
        session.refresh_from_db()
        assert session.verified_email == "user@example.com"


@pytest.mark.django_db
class TestConnectUserEmailUniqueConstraint:
    @pytest.mark.parametrize(
        "email, is_active, should_raise",
        [
            ("shared@example.com", True, True),  # two active users, same email → error
            ("", True, False),  # two active users, blank email → ok
            ("shared@example.com", False, False),  # two inactive users, same email → ok
        ],
    )
    def test_email_uniqueness_constraint(self, email, is_active, should_raise):
        UserFactory(email=email, is_active=is_active)
        if should_raise:
            with pytest.raises(IntegrityError):
                UserFactory(email=email, is_active=is_active)
        else:
            UserFactory(email=email, is_active=is_active)  # must not raise


# A token is always six digits, so this can never accidentally be the right one.
WRONG_TOKEN = "not-the-token"


def burn_token(device):
    for _ in range(MAX_OTP_VERIFY_ATTEMPTS):
        assert not device.verify_token(WRONG_TOKEN)


def wind_back(device, elapsed):
    device.otp_last_sent = now() - elapsed
    device.save()


PHONE_DEVICE_FACTORIES = [PhoneDeviceFactory, SessionPhoneDeviceFactory]
EMAIL_DEVICE_FACTORIES = [UserEmailOTPDeviceFactory, SessionEmailOTPDeviceFactory]
DEVICE_FACTORIES = PHONE_DEVICE_FACTORIES + EMAIL_DEVICE_FACTORIES


@pytest.fixture(params=DEVICE_FACTORIES, ids=lambda f: f._meta.model.__name__)
def otp_device(request, db):
    return request.param()


@pytest.fixture(params=EMAIL_DEVICE_FACTORIES, ids=lambda f: f._meta.model.__name__)
def email_device(request, db):
    return request.param()


@pytest.fixture(params=PHONE_DEVICE_FACTORIES, ids=lambda f: f._meta.model.__name__)
def phone_device(request, db):
    return request.param()


@pytest.fixture(autouse=True)
def mock_otp_delivery():
    with (
        mock.patch("delivery.channels.DeliveryChannel.send_otp"),
        mock.patch("users.email_utils.send_email_otp_message"),
    ):
        yield


@pytest.mark.django_db
class TestOTPDeviceFailedVerifications:
    def test_counter_starts_at_zero(self, otp_device):
        assert otp_device.failed_verifications == 0
        assert otp_device.verify_attempts_left == MAX_OTP_VERIFY_ATTEMPTS
        assert not otp_device.is_exhausted

    def test_failed_verify_increments_counter(self, otp_device):
        otp_device.generate_challenge()

        for expected_failures in range(1, MAX_OTP_VERIFY_ATTEMPTS + 1):
            assert not otp_device.verify_token(WRONG_TOKEN)
            assert otp_device.failed_verifications == expected_failures
            assert otp_device.verify_attempts_left == MAX_OTP_VERIFY_ATTEMPTS - expected_failures

        assert otp_device.is_exhausted

    def test_exhaustion_burns_the_token(self, otp_device):
        otp_device.generate_challenge()
        correct_token = otp_device.token

        for _ in range(MAX_OTP_VERIFY_ATTEMPTS):
            assert not otp_device.verify_token(WRONG_TOKEN)

        otp_device.refresh_from_db()
        assert otp_device.token is None
        assert otp_device.valid_until <= now()

        assert not otp_device.verify_token(correct_token)

    def test_verifying_an_exhausted_device_does_not_climb_further(self, otp_device):
        otp_device.generate_challenge()
        for _ in range(MAX_OTP_VERIFY_ATTEMPTS + 2):
            assert not otp_device.verify_token(WRONG_TOKEN)

        assert otp_device.failed_verifications == MAX_OTP_VERIFY_ATTEMPTS
        assert otp_device.verify_attempts_left == 0

    def test_successful_verify_resets_counter(self, otp_device):
        otp_device.generate_challenge()
        correct_token = otp_device.token

        assert not otp_device.verify_token(WRONG_TOKEN)
        assert not otp_device.verify_token(WRONG_TOKEN)
        assert otp_device.failed_verifications == 2

        assert otp_device.verify_token(correct_token)
        assert otp_device.failed_verifications == 0

        otp_device.refresh_from_db()
        assert otp_device.failed_verifications == 0

    def test_natural_expiry_resets_counter_and_backoff(self, otp_device):
        otp_device.generate_challenge()
        assert otp_device.attempts == 1

        assert not otp_device.verify_token(WRONG_TOKEN)
        assert not otp_device.verify_token(WRONG_TOKEN)

        otp_device.valid_until = now() - timedelta(minutes=1)
        otp_device.save()
        otp_device.generate_challenge()

        assert otp_device.failed_verifications == 0
        assert otp_device.attempts == 1
        assert otp_device.burned_tokens == 0

    def test_burn_delays_the_next_email_by_an_hour(self, email_device):
        email_device.generate_challenge()
        assert email_device.attempts == 1

        burn_token(email_device)

        with pytest.raises(RateLimitedError) as excinfo:
            email_device._attempt_send(valid_secs=1800)

        assert excinfo.value.retry_after_seconds == pytest.approx(3600, abs=5)

        email_device.refresh_from_db()
        assert email_device.token is None
        assert email_device.is_exhausted
        assert email_device.burned_tokens == 1

    def test_email_burn_cooldown_doubles_in_hours(self, email_device):
        email_device.generate_challenge()

        for expected_hours in [1, 2, MAX_OTP_BURN_COOLDOWN_HOURS]:
            burn_token(email_device)

            with pytest.raises(RateLimitedError) as excinfo:
                email_device._attempt_send(valid_secs=1800)
            assert excinfo.value.retry_after_seconds == pytest.approx(expected_hours * 3600, abs=5)

            wind_back(email_device, timedelta(hours=expected_hours))
            email_device.generate_challenge()
            assert email_device.token is not None
            assert not email_device.is_exhausted

        assert email_device.burned_tokens == 3

    def test_phone_burn_stays_on_the_minute_ladder(self, phone_device):
        phone_device.generate_challenge()
        assert phone_device.attempts == 1

        burn_token(phone_device)

        with pytest.raises(RateLimitedError) as excinfo:
            phone_device._attempt_send(valid_secs=1800)
        assert excinfo.value.retry_after_seconds == pytest.approx(2 * 60, abs=5)

        wind_back(phone_device, timedelta(minutes=2))
        phone_device.generate_challenge()

        assert phone_device.burned_tokens == 1
        assert phone_device.token is not None
        assert phone_device.attempts == 2

    def test_resend_without_burning_stays_on_the_minute_ladder(self, otp_device):
        otp_device.generate_challenge()
        assert otp_device.attempts == 1

        assert not otp_device.verify_token(WRONG_TOKEN)
        assert not otp_device.verify_token(WRONG_TOKEN)

        with pytest.raises(RateLimitedError) as excinfo:
            otp_device._attempt_send(valid_secs=1800)
        assert excinfo.value.retry_after_seconds == pytest.approx(2 * 60, abs=5)

        wind_back(otp_device, timedelta(minutes=2))
        otp_device.generate_challenge()
        assert otp_device.burned_tokens == 0
        assert otp_device.attempts == 2

    def test_successful_verify_resets_the_burn_ladder(self, otp_device):
        otp_device.generate_challenge()
        burn_token(otp_device)
        assert otp_device.burned_tokens == 1

        wind_back(otp_device, timedelta(hours=1))
        otp_device.generate_challenge()
        assert otp_device.verify_token(otp_device.token)

        otp_device.refresh_from_db()
        assert otp_device.burned_tokens == 0


@pytest.mark.django_db(transaction=True)
class TestOTPDeviceConcurrentVerification:
    def test_racing_wrong_guesses_each_count(self, otp_device):
        otp_device.generate_challenge()

        racers = 2
        start = threading.Barrier(racers)
        errors = []

        def attempt_verify():
            try:
                start.wait(timeout=10)
                otp_device.__class__.objects.get(pk=otp_device.pk).verify_token(WRONG_TOKEN)
            except Exception as e:
                errors.append(e)
            finally:
                connection.close()

        threads = [threading.Thread(target=attempt_verify) for _ in range(racers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)

        assert not errors, errors
        otp_device.refresh_from_db()
        assert otp_device.failed_verifications == racers


@pytest.mark.django_db
class TestUserOTPLimit:
    def test_caps_otps_across_a_users_numbers(self, config):
        config.OTP_USER_HOURLY_LIMIT = 2
        user = UserFactory()
        primary, secondary, payment = (PhoneDeviceFactory(user=user) for _ in range(3))
        primary.generate_challenge()
        secondary.generate_challenge()

        with pytest.raises(RateLimitedError) as excinfo:
            payment.generate_challenge(suppress_rate_limit=False)

        assert excinfo.value.retry_after_seconds > 0
        payment.refresh_from_db()
        assert payment.otp_last_sent is None

    def test_users_are_counted_separately(self, config):
        config.OTP_USER_HOURLY_LIMIT = 1
        PhoneDeviceFactory().generate_challenge()

        PhoneDeviceFactory().generate_challenge(suppress_rate_limit=False)

    def test_session_devices_without_a_user_are_not_capped_per_user(self, config):
        config.OTP_USER_HOURLY_LIMIT = 0
        device = SessionPhoneDeviceFactory()
        assert device.user_id is None

        device.generate_challenge()

        device.refresh_from_db()
        assert device.otp_last_sent is not None


@pytest.mark.django_db
class TestUserOTPLimitWindows:
    def test_hourly_rejections_do_not_use_up_the_daily_limit(self, config):
        config.OTP_USER_HOURLY_LIMIT = 1
        config.OTP_USER_DAILY_LIMIT = 2
        user = UserFactory()
        with mock.patch("utils.rate_limit.time.time", return_value=1000.0):
            PhoneDeviceFactory(user=user).generate_challenge()
            for _ in range(3):
                with pytest.raises(RateLimitedError):
                    PhoneDeviceFactory(user=user).generate_challenge(suppress_rate_limit=False)

        with mock.patch("utils.rate_limit.time.time", return_value=1000.0 + 60 * 60):
            PhoneDeviceFactory(user=user).generate_challenge(suppress_rate_limit=False)

    @pytest.mark.parametrize(
        "error, expected",
        [
            (SendRateLimitedError(60), RateLimitedError),
            (CountryNotSupportedError(92), UnsupportedCountryError),
            (SendError("twilio", "account suspended"), SendError),
        ],
    )
    def test_otps_that_are_not_sent_do_not_count(self, config, error, expected):
        config.OTP_USER_HOURLY_LIMIT = 1
        user = UserFactory()
        with mock.patch("delivery.channels.DeliveryChannel.send_otp", side_effect=error), pytest.raises(expected):
            PhoneDeviceFactory(user=user).generate_challenge(suppress_rate_limit=False)

        PhoneDeviceFactory(user=user).generate_challenge(suppress_rate_limit=False)


@pytest.mark.django_db
class TestRateLimitLogging:
    def _events(self, caplog, event):
        return [r.rate_limit for r in caplog.records if getattr(r, "rate_limit", {}).get("event") == event]

    def test_a_resend_within_the_cooldown_is_logged(self, caplog):
        device = PhoneDeviceFactory()
        device.generate_challenge()

        with pytest.raises(RateLimitedError):
            device.generate_challenge(suppress_rate_limit=False)

        (blocked,) = self._events(caplog, "rate_limit_blocked")
        assert blocked["kind"] == "resend_cooldown"
        assert blocked["device"] == "PhoneDevice"
        assert blocked["user_id"] == device.user_id
        assert blocked["retry_after_seconds"] > 0

    def test_a_suppressed_rate_limit_is_logged(self, caplog):
        device = PhoneDeviceFactory()
        device.generate_challenge()

        device.generate_challenge()

        (suppressed,) = self._events(caplog, "rate_limit_suppressed")
        assert suppressed["user_id"] == device.user_id
        assert suppressed["retry_after_seconds"] > 0

    def test_a_blocked_user_otp_is_logged_with_the_user(self, config, caplog):
        config.OTP_USER_HOURLY_LIMIT = 0
        device = PhoneDeviceFactory()

        with pytest.raises(RateLimitedError):
            device.generate_challenge(suppress_rate_limit=False)

        (blocked,) = self._events(caplog, "rate_limit_blocked")
        assert blocked["kind"] == "user"
        assert blocked["user_id"] == device.user_id


@pytest.mark.django_db
class TestAddCredential:
    def _add(self, user, credential, capture, push_error=None):
        with (
            mock.patch("messaging.tasks.send_bulk_notification_task.delay", side_effect=push_error) as push,
            capture(execute=True),
        ):
            UserCredential.add_credential(user, credential, request=None)
        return push

    def test_new_credential_sends_push(self, django_capture_on_commit_callbacks, credential_issuing_authority):
        user = UserFactory()
        credential = CredentialFactory(issuer=credential_issuing_authority)

        push = self._add(user, credential, django_capture_on_commit_callbacks)

        push.assert_called_once()
        kwargs = push.call_args.kwargs
        user_credential = UserCredential.objects.get(user=user, credential=credential)
        assert kwargs["usernames"] == [user.username]
        assert credential.title in kwargs["body"]
        data = kwargs["data"]
        assert data["action"] == CREDENTIAL_AWARDED_ACTION
        assert data["invite_id"] == user_credential.invite_id
        assert data["accept_url"].endswith(reverse("accept_credential", args=(user_credential.invite_id,)))
        assert all(isinstance(value, str) for value in data.values())

    def test_existing_credential_sends_nothing(self, django_capture_on_commit_callbacks, credential_issuing_authority):
        user_credential = UserCredentialFactory(credential__issuer=credential_issuing_authority)

        push = self._add(user_credential.user, user_credential.credential, django_capture_on_commit_callbacks)

        push.assert_not_called()

    def test_broker_failure_is_logged_not_raised(
        self, django_capture_on_commit_callbacks, credential_issuing_authority, caplog
    ):
        user = UserFactory()
        credential = CredentialFactory(issuer=credential_issuing_authority)

        push = self._add(user, credential, django_capture_on_commit_callbacks, KombuOperationalError("down"))

        push.assert_called_once()
        assert UserCredential.objects.filter(user=user, credential=credential).exists()
        assert "Credential awarded push not queued" in caplog.text
