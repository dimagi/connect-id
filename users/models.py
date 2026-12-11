import base64
import hashlib
import logging
import os
from datetime import timedelta
from functools import partial
from secrets import token_hex
from uuid import uuid4

import sentry_sdk
from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import AbstractUser, AnonymousUser
from django.contrib.sites.models import Site
from django.db import models, transaction
from django.db.models.functions import Lower
from django.urls import reverse
from django.utils.timezone import now
from django_otp.models import SideChannelDevice
from geopy.geocoders import MapBox
from kombu.exceptions import OperationalError as KombuOperationalError
from oauth2_provider.generators import generate_client_id, generate_client_secret
from phonenumber_field.modelfields import PhoneNumberField

from delivery.base import CountryNotSupportedError, CountryRateLimitedError, SendRateLimitedError
from delivery.channels import DeliveryChannel, otp_sms_body
from sms.limits import hit_user_otp_limit, release_user_otp_limit
from users.exceptions import RateLimitedError, RecoveryPinNotSetError, UnsupportedCountryError
from users.hashers import check_secret_password, make_secret_password
from users.services import get_user_photo_base64
from users.validators import validate_language_codes, validate_not_after_tomorrow
from utils.rate_limit import BLOCKED, SUPPRESSED, log_event
from utils.security_log import OTP_FAILED, log_security_event

from .const import (
    CREDENTIAL_AWARDED_ACTION,
    MAX_BACKUP_CODE_ATTEMPTS,
    MAX_OTP_BURN_COOLDOWN_HOURS,
    MAX_OTP_VERIFY_ATTEMPTS,
)

logger = logging.getLogger(__name__)


class ConnectUser(AbstractUser):
    class DeviceSecurity(models.TextChoices):
        PIN = "pin", "pin"
        BIOMETRIC = "biometric", "biometric"

    phone_number = PhoneNumberField()
    phone_validated = models.BooleanField(default=False)
    recovery_phone = PhoneNumberField(blank=True)
    recovery_phone_validated = models.BooleanField(default=False)
    name = models.TextField(max_length=150, blank=True)
    dob = models.DateField(blank=True, null=True, validators=[validate_not_after_tomorrow])
    gender = models.CharField(max_length=32, blank=True, null=True)
    languages = models.CharField(max_length=1000, blank=True, null=True, validators=[validate_language_codes])
    education = models.CharField(max_length=32, blank=True, null=True)
    chw_experience = models.CharField(max_length=32, blank=True, null=True)
    tech_proficiency = models.CharField(max_length=32, blank=True, null=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    # this is effectively a password so use set_recovery_pin to
    # store a hashed value rather than setting it directly
    recovery_pin = models.CharField(null=True, blank=True, max_length=128)
    recovery_phone_validation_deadline = models.DateField(blank=True, null=True)
    deactivation_token = models.CharField(max_length=25, blank=True, null=True)
    deactivation_token_valid_until = models.DateTimeField(blank=True, null=True)

    device_security = models.CharField(choices=DeviceSecurity.choices, default=DeviceSecurity.BIOMETRIC, max_length=15)
    is_locked = models.BooleanField(default=False)
    failed_backup_code_attempts = models.IntegerField(default=0)

    hq_sso_date = models.DateTimeField(null=True, blank=True)

    # removed from base class
    first_name = None
    last_name = None

    REQUIRED_FIELDS = ["phone_number", "name"]

    @classmethod
    def get_device_security_requirement(cls, phone_number, invited_user=False) -> str:
        if invited_user:
            return ConnectUser.DeviceSecurity.PIN.value
        try:
            user = cls.objects.get(phone_number=phone_number, is_active=True)
        except ConnectUser.DoesNotExist:
            return ConnectUser.DeviceSecurity.BIOMETRIC.value
        return user.device_security

    def set_recovery_pin(self, pin):
        hashed_value = make_password(pin)
        self.recovery_pin = hashed_value

    def check_recovery_pin(self, pin):
        if not self.recovery_pin:
            raise RecoveryPinNotSetError("Recovery pin is not set")
        return check_password(pin, self.recovery_pin)

    def set_password(self, raw_password):
        self.password = make_secret_password(raw_password)
        self._password = raw_password

    def check_password(self, raw_password):
        return check_secret_password(raw_password, self.password, partial(rehash_password, self))

    def get_photo(self):
        return get_user_photo_base64(self.username)

    def add_failed_backup_code_attempt(self):
        self.failed_backup_code_attempts += 1
        self.save()

    def reset_failed_backup_code_attempts(self):
        self.failed_backup_code_attempts = 0

    @property
    def backup_code_attempts_left(self):
        return max(MAX_BACKUP_CODE_ATTEMPTS - self.failed_backup_code_attempts, 0)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["phone_number"],
                condition=models.Q(is_active=True),
                name="phone_number_active_user",
            ),
            models.UniqueConstraint(Lower("username"), name="unique_lower_user"),
            models.UniqueConstraint(
                fields=["email"],
                condition=models.Q(is_active=True) & ~models.Q(email=""),
                name="email_active_user",
            ),
        ]


class UserKey(models.Model):
    user = models.ForeignKey(ConnectUser, on_delete=models.CASCADE)
    key = models.CharField(max_length=60)
    valid = models.BooleanField(default=True)
    created = models.DateTimeField(auto_now_add=True)

    @classmethod
    def get_or_create_key_for_user(cls, user):
        user_key = cls.objects.filter(user=user, valid=True).first()
        if not user_key:
            user_key = UserKey(user=user)
            bin_key = os.urandom(32)
            user_key.key = base64.b64encode(bin_key).decode("utf-8")
        user_key.save()
        return user_key


class BaseOTPDevice(SideChannelDevice):
    """Abstract base for OTP devices with exponential backoff and a failed-verify limit."""

    otp_last_sent = models.DateTimeField(null=True, blank=True)
    attempts = models.IntegerField(default=1)
    failed_verifications = models.IntegerField(default=0)
    burned_tokens = models.IntegerField(default=0)

    burn_cooldown_in_hours = False

    class Meta:
        abstract = True

    @property
    def is_otp_close_to_expiry(self):
        if self.valid_until is None:
            return True
        return self.valid_until - now() <= timedelta(minutes=5)

    @property
    def verify_attempts_left(self):
        return max(MAX_OTP_VERIFY_ATTEMPTS - self.failed_verifications, 0)

    @property
    def is_exhausted(self):
        return self.verify_attempts_left == 0

    @property
    def resend_retry_after_seconds(self):
        """Seconds until the next code may be sent, or 0 if one may be sent now."""
        if self.otp_last_sent is None:
            return 0
        return max(self._seconds_left_in_cooldown(self._resend_cooldown(self.is_exhausted)), 0)

    def _seconds_left_in_cooldown(self, cooldown):
        return int((cooldown - (now() - self.otp_last_sent)).total_seconds())

    def _burn_token(self):
        self.token = None
        self.valid_until = now()
        self.burned_tokens += 1

    def verify_token(self, token):
        """Verify a token, counting wrong guesses and burning the token once they run out."""
        with transaction.atomic():
            # Lock this device's row and re-read the counter and token under the lock, so
            # concurrent wrong guesses each count rather than collapsing into one.
            locked = self.__class__.objects.select_for_update().get(pk=self.pk)
            self.failed_verifications = locked.failed_verifications
            self.burned_tokens = locked.burned_tokens
            self.token = locked.token
            self.valid_until = locked.valid_until
            if self.is_exhausted:
                self._log_failed_verification("exhausted")
                return False
            verified = super().verify_token(token)
            if verified:
                self.failed_verifications = 0
                self.burned_tokens = 0
            else:
                self.failed_verifications += 1
                if self.is_exhausted:
                    self._burn_token()
                self._log_failed_verification("incorrect")
            self.save()
            return verified

    def _log_failed_verification(self, reason):
        log_security_event(
            OTP_FAILED,
            device=type(self).__name__,
            user_id=self._target_account_id(),
            reason=reason,
            attempts_left=self.verify_attempts_left,
        )

    def _target_account_id(self):
        """The account a code was for. A session device has no user until the account is known, so it is the
        active account on the session's number, if there is one: the one a recovery is for."""
        user_id = getattr(self, "user_id", None)
        session = getattr(self, "session", None)
        if user_id is not None or session is None:
            return user_id
        account = ConnectUser.objects.filter(phone_number=session.phone_number, is_active=True)
        return account.values_list("pk", flat=True).first()

    def _send_otp(self, **send_options):
        raise NotImplementedError

    # The fields _reserve_send() may change, and _undo_reservation() puts back.
    _SEND_STATE_FIELDS = ("otp_last_sent", "attempts", "token", "valid_until", "failed_verifications")

    def _attempt_send(self, valid_secs, **send_options):
        """Send the code, making a new one if needed. `send_options` are passed on to _send_otp().

        The send is reserved under the row lock, then made after the lock is released, so a slow SMS or
        WhatsApp vendor doesn't hold the lock. If the send fails, the reservation is undone.
        """
        before = self._reserve_send(valid_secs)
        try:
            self._send_otp(**send_options)
        except Exception:
            self._undo_reservation(before)
            raise

    def _reserve_send(self, valid_secs) -> dict:
        """Check the resend cooldown and record a send, before the code actually goes out.

        Under a lock on this device's row it:
        - makes a new code if the current one is close to expiry, clearing the counters unless the
          code was burned by too many wrong guesses (a burned code keeps its longer cooldown);
        - raises RateLimitedError if the cooldown since the last send hasn't passed;
        - otherwise sets `otp_last_sent`, counts the attempt and saves.

        Why: the cooldown is what stops a caller from sending code after code. Without the lock, two
        requests arriving together would both read the old `otp_last_sent`, both pass the check, and
        both send. Reserving first and sending later (in _attempt_send) means the lock is held only for
        this quick check, not for the slow SMS or WhatsApp call.

        Returns the fields as they were before, so _undo_reservation() can put them back if the send
        fails. That way a failed send neither starts a cooldown nor replaces the code the user has.
        """
        with transaction.atomic():
            # Lock this device's row and read its persisted state under the lock,
            # so two concurrent generate_challenge() calls cannot both pass the
            # resend gate.
            locked = self.__class__.objects.select_for_update().get(pk=self.pk)
            before = {field: getattr(locked, field) for field in self._SEND_STATE_FIELDS}
            for field, value in before.items():
                setattr(self, field, value)
            self.burned_tokens = locked.burned_tokens
            was_burned = False
            if self.is_otp_close_to_expiry:
                was_burned = self.is_exhausted  # read before the counter is cleared
                self.failed_verifications = 0
                if not was_burned:
                    self.otp_last_sent = None
                    self.attempts = 0
                self.generate_token(valid_secs=valid_secs)
            cooldown = self._resend_cooldown(was_burned)
            if self.otp_last_sent is None or now() - self.otp_last_sent >= cooldown:
                self.otp_last_sent = now()
                self.attempts += 1
                self.save()
                return before
            else:
                retry_after = self._seconds_left_in_cooldown(cooldown)
                log_event(
                    BLOCKED,
                    {
                        "scope": "otp",
                        "kind": "resend_cooldown",
                        "device": type(self).__name__,
                        "user_id": getattr(self, "user_id", None),
                        "attempts": self.attempts,
                        "retry_after_seconds": retry_after,
                    },
                )
                raise RateLimitedError(retry_after)

    def _undo_reservation(self, before: dict):
        """Put back the state from before a send that then failed, so it starts no cooldown and keeps the old code.

        Only if the row still holds what the reservation saved. If anything has changed since (another send was
        reserved, or the code was verified or guessed at), the row is left alone: undoing it would wipe out that
        change, e.g. bring back a code that was used or burned.
        """
        reserved = {field: getattr(self, field) for field in self._SEND_STATE_FIELDS}
        self.__class__.objects.filter(pk=self.pk, **reserved).update(**before)
        for field, value in before.items():
            setattr(self, field, value)

    def _resend_cooldown(self, was_burned):
        """How long to wait before the next code goes out.
        Email OTPs require cooldown in hours when burned
        """
        if not (was_burned and self.burn_cooldown_in_hours):
            return timedelta(minutes=2**self.attempts)
        burns = max(self.burned_tokens, 1)
        return timedelta(hours=min(2 ** (burns - 1), MAX_OTP_BURN_COOLDOWN_HOURS))


class BasePhoneDevice(BaseOTPDevice):
    phone_number = PhoneNumberField()

    class Meta:
        abstract = True

    @property
    def otp_message(self):
        return otp_sms_body(self.token)

    def _send_otp(self, channel=DeliveryChannel.SMS):
        # Session devices have no user until the account is known; their number and country caps still apply.
        if self.user_id:
            exceeded = hit_user_otp_limit(self.user_id)
            if exceeded:
                raise RateLimitedError(exceeded.retry_after_seconds)
        try:
            channel.send_otp(to=self.phone_number, code=self.token)
        except Exception as e:
            if self.user_id:
                # Nothing was sent, so it shouldn't count against the user.
                release_user_otp_limit(self.user_id)
            if isinstance(e, SendRateLimitedError):
                raise RateLimitedError(e.retry_after_seconds, by_country=isinstance(e, CountryRateLimitedError)) from e
            if isinstance(e, CountryNotSupportedError):
                raise UnsupportedCountryError() from e
            raise

    def generate_challenge(self, channel=DeliveryChannel.SMS):
        self._attempt_send(valid_secs=1800, channel=channel)
        return self.otp_message


class PhoneDevice(BasePhoneDevice):
    user = models.ForeignKey(ConnectUser, on_delete=models.CASCADE)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["phone_number", "user"], name="phone_number_user")]

    def generate_challenge(self, suppress_rate_limit=True, channel=DeliveryChannel.SMS):
        """Callers that cannot report a wait leave suppress_rate_limit on, making a rate limit a no-op."""
        try:
            return super().generate_challenge(channel=channel)
        except RateLimitedError as e:
            if not suppress_rate_limit:
                raise
            # The caller reports success, so the user waits for a code that isn't coming.
            log_event(
                SUPPRESSED,
                {"scope": "otp", "user_id": self.user_id, "retry_after_seconds": e.retry_after_seconds},
            )
            return self.otp_message


class RecoveryStatus(models.Model):
    class RecoverySteps(models.TextChoices):
        CONFIRM_PRIMARY = "primary"
        CONFIRM_SECONDARY = "secondary"
        RESET_PASSWORD = "password"

    secret_key = models.TextField()
    user = models.ForeignKey(ConnectUser, on_delete=models.CASCADE, unique=True)
    step = models.TextField(choices=RecoverySteps.choices)


class ServerKeys(models.Model):
    name = models.CharField(max_length=255)
    client_id = models.CharField(max_length=100, unique=True, db_index=True, default=generate_client_id)
    secret_key = models.CharField(max_length=255, default=generate_client_secret)

    def __str__(self):
        return self.name

    class Meta:
        verbose_name = "Server Keys"
        verbose_name_plural = "Server Keys"


class IssuingAuthority(models.Model):
    class IssuingAuthorityTypes(models.TextChoices):
        CONNECT = "CONNECT", "CONNECT"
        HQ = "HQ", "HQ"

    class IssuingAuthorityEnvironments(models.TextChoices):
        PRODUCTION = "production", "production"
        STAGING = "staging", "staging"
        INDIA = "india", "india"

    issuing_authority = models.CharField(max_length=50, choices=IssuingAuthorityTypes.choices)
    issuer_environment = models.CharField(max_length=50, choices=IssuingAuthorityEnvironments.choices)
    server_credentials = models.ForeignKey(ServerKeys, on_delete=models.PROTECT)

    class Meta:
        verbose_name = "Issuing Authority"
        verbose_name_plural = "Issuing Authorities"


class Credential(models.Model):
    class CredentialTypes(models.TextChoices):
        APP_ACTIVITY = "APP_ACTIVITY", "APP_ACTIVITY"
        LEARN = "LEARN", "LEARN"
        DELIVER = "DELIVER", "DELIVER"

    uuid = models.UUIDField(default=uuid4)
    title = models.CharField(max_length=300)
    issuer = models.ForeignKey(IssuingAuthority, on_delete=models.PROTECT)
    created_at = models.DateTimeField(auto_now_add=True)
    level = models.CharField(max_length=50)  # credential level/code (e.g. 3_MONTHS_ACTIVE)
    type = models.CharField(max_length=50, choices=CredentialTypes.choices)
    app_id = models.CharField(max_length=50, blank=True, null=True)
    opportunity_id = models.CharField(max_length=50, blank=True, null=True)
    slug = models.CharField(max_length=50)

    class Meta:
        unique_together = ("issuer", "level", "type", "slug")


class UserCredential(models.Model):
    user = models.ForeignKey(ConnectUser, on_delete=models.CASCADE)
    credential = models.ForeignKey(Credential, on_delete=models.CASCADE)
    accepted = models.BooleanField(default=False)
    invite_id = models.CharField(max_length=50, default=uuid4, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("user", "credential")

    @classmethod
    def add_credential(cls, user, credential, request):
        user_credential, created = cls.objects.get_or_create(user=user, credential=credential)
        if created:
            user_credential.notify_awarded()

    def notify_awarded(self):
        domain = Site.objects.get_current().domain
        location = reverse("accept_credential", args=(self.invite_id,))
        title = self.credential.title
        notification = {
            "usernames": [self.user.username],
            "title": "New credential",
            "body": f"You have been given credential '{title}'. Tap to accept it.",
            "data": {
                "action": CREDENTIAL_AWARDED_ACTION,
                "invite_id": str(self.invite_id),
                "accept_url": f"https://{domain}{location}",
                "credential_title": title,
            },
        }
        transaction.on_commit(partial(_queue_credential_awarded_push, self.pk, notification))


def _queue_credential_awarded_push(user_credential_id, notification):
    """Queue the push, logging a broker failure instead of raising it.

    Raising would fail the rest of an AddCredential batch, and the award is already saved either way, so a
    retry wouldn't resend the push. The catch is inside the on_commit callback (not around delay_on_commit),
    so it also covers the case where the callback runs after an enclosing transaction commits.
    """
    # Imported here: messaging imports users.models.
    from messaging.tasks import send_bulk_notification_task

    try:
        send_bulk_notification_task.delay(**notification)
    except KombuOperationalError:
        logger.exception("Credential awarded push not queued for UserCredential %s", user_credential_id)


class ConfigurationSession(models.Model):
    key = models.CharField(max_length=70, primary_key=True)
    created = models.DateTimeField(auto_now_add=True)
    expires = models.DateTimeField()
    phone_number = PhoneNumberField()
    is_phone_validated = models.BooleanField(default=False)
    gps_location = models.CharField(max_length=100, blank=True, null=True)  # GPS coordinates in format "lat lon"
    invited_user = models.BooleanField(default=False)
    device_id = models.CharField(max_length=255, blank=True, null=True)
    device = models.CharField(max_length=255, blank=True, null=True)
    verified_email = models.EmailField(blank=True, null=True)
    backup_code_verified = models.BooleanField(default=False)

    def __str__(self):
        return self.key

    def save(self, *args, **kwargs):
        if not self.key:
            self.key = self.generate_key()
        if not self.expires:
            self.expires = now() + timedelta(hours=4)
        return super().save(*args, **kwargs)

    @staticmethod
    def generate_key():
        return token_hex()

    def is_valid(self):
        return self.expires > now()

    def country_code(self):
        if not settings.MAPBOX_ACCESS_TOKEN or not self.gps_location:
            return None

        try:
            coords = self.gps_location.split()
            lat, lon = float(coords[0]), float(coords[1])
        except (ValueError, IndexError):
            return None

        geolocator = MapBox(api_key=settings.MAPBOX_ACCESS_TOKEN)
        try:
            location = geolocator.reverse(query=(lat, lon), exactly_one=True)
        except Exception as e:
            sentry_sdk.capture_exception(e)
            return None

        if not location or not location.raw:
            return None

        raw = location.raw
        context = raw.get("context", [])
        country_code = None
        for item in context:
            if "country" in item.get("id", ""):
                country_code = item.get("short_code") or item.get("country_code")
                break

        if country_code:
            return country_code.split("-")[0].lower()


class SessionPhoneDevice(BasePhoneDevice):
    session = models.ForeignKey(ConfigurationSession, on_delete=models.CASCADE)
    # this is non-nullable field on the base SideChannelDevice, so make it nullable
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True)
    # For monitoring only - indicates whether a manual read of the OTP had to be requested
    has_manual_otp = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["phone_number", "session"], name="phone_number_session")]


class BaseEmailOTPDevice(BaseOTPDevice):
    email = models.EmailField()

    burn_cooldown_in_hours = True

    class Meta:
        abstract = True

    def _send_otp(self):
        from users.email_utils import send_email_otp_message

        validity_minutes = settings.EMAIL_OTP_VALIDITY_SECONDS // 60
        send_email_otp_message(self.email, self.token, validity_minutes)

    def generate_challenge(self):
        self._attempt_send(valid_secs=settings.EMAIL_OTP_VALIDITY_SECONDS)


class UserEmailOTPDevice(BaseEmailOTPDevice):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["user", "email"], name="user_email_otp_device_user_email"),
        ]


class SessionEmailOTPDevice(BaseEmailOTPDevice):
    session = models.ForeignKey(ConfigurationSession, on_delete=models.CASCADE)
    # non-nullable on the base SideChannelDevice — override to nullable for session-owned devices
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["session", "email"], name="session_email_otp_device_session_email"),
        ]


class DeviceIntegritySample(models.Model):
    request_id = models.CharField(max_length=255, unique=True)
    device_id = models.CharField(max_length=255)
    created = models.DateTimeField(auto_now_add=True)
    is_demo_user = models.BooleanField(default=False)
    google_verdict = models.JSONField()
    passed = models.BooleanField()
    passed_request_check = models.BooleanField()
    passed_app_integrity_check = models.BooleanField()
    passed_device_integrity_check = models.BooleanField()
    passed_account_details_check = models.BooleanField()

    class Meta:
        ordering = ["-created"]


class UserDeviceInfo(models.Model):
    user = models.ForeignKey("ConnectUser", on_delete=models.CASCADE, related_name="devices")
    device = models.CharField(max_length=255)
    password = models.CharField(max_length=128)
    last_accessed = models.DateTimeField()
    date_created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-last_accessed"]

    def set_password(self, raw_password):
        self.password = make_secret_password(raw_password)

    def check_password(self, raw_password):
        return check_secret_password(raw_password, self.password, partial(rehash_password, self))


class SessionUser(AnonymousUser):
    """Fake user for a request authenticated with a ConfigurationSession token.

    It has no pk. `throttle_ident` names the phone number the session is for (hashed, so the number is
    not stored in the throttle cache), so each number gets its own throttle bucket
    (utils.rest_framework.ServiceAwareUserRateThrottle) rather than every session sharing the one keyed on
    pk None.
    """

    def __init__(self, session=None):
        self.throttle_ident = None
        if session is not None:
            digest = hashlib.sha256(str(session.phone_number).encode()).hexdigest()[:32]
            self.throttle_ident = f"session_phone:{digest}"

    @property
    def is_authenticated(self):
        return True


def rehash_password(obj, raw_password):
    """Replace obj's stored hash with a new one, unless the password changed since it was checked."""
    new_hash = make_secret_password(raw_password)
    if type(obj).objects.filter(pk=obj.pk, password=obj.password).update(password=new_hash):
        obj.password = new_hash
