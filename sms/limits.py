"""Which destination countries may receive SMS, and how many."""

from constance import config
from phonenumber_field.phonenumber import PhoneNumber

from utils.config import code_set
from utils.rate_limit import Exceeded, Limit, hit, release

HOUR = 60 * 60
DAY = 24 * HOUR


def mask(number: PhoneNumber) -> str:
    if number.country_code is None:
        return "an unparseable number"
    return f"+{number.country_code} …{number.as_e164[-3:]}"


def is_country_supported(number: PhoneNumber) -> bool:
    supported = code_set("SMS_SUPPORTED_COUNTRY_CODES")
    return not supported or str(number.country_code) in supported


def hit_country_limit(scope: str, number: PhoneNumber) -> Exceeded | None:
    """Count one `scope` event (e.g. "sms") for the number's country.

    Real users in the country are blocked until the window ends, so nearing and reaching the limit are
    reported to Sentry, once per window each.
    """
    return hit(
        _country_key(scope=scope, number=number),
        _country_limits(),
        log_fields={"scope": scope, "kind": "country", "country_code": number.country_code},
        report=True,
    )


def release_country_limit(scope: str, number: PhoneNumber):
    """Take back an event counted by hit_country_limit that was then not sent."""
    release(key=_country_key(scope=scope, number=number), limits=_country_limits())


def _country_key(scope: str, number: PhoneNumber) -> str:
    return f"{scope}:country:{number.country_code}"


def _country_limits() -> list[Limit]:
    return [
        _warned_limit(config.PHONE_COUNTRY_HOURLY_LIMIT, HOUR),
        _warned_limit(config.PHONE_COUNTRY_DAILY_LIMIT, DAY),
    ]


def _warned_limit(max_count: int, window_seconds: int) -> Limit:
    """A limit that warns once its count reaches RATE_LIMIT_WARN_FRACTION of the maximum."""
    warn_at = int(max_count * config.RATE_LIMIT_WARN_FRACTION)
    return Limit(max_count, window_seconds, warn_at=warn_at if 0 < warn_at < max_count else None)


def hit_user_otp_limit(user_id: int) -> Exceeded | None:
    """Count one OTP for the user, whichever of their numbers it goes to. A rejected OTP isn't counted."""
    log_fields = {"scope": "otp", "kind": "user", "user_id": user_id}
    exceeded = hit(f"otp:user:{user_id}", _user_otp_limits(), log_fields=log_fields)
    if exceeded:
        # A blocked OTP leaves the device's resend cooldown unchanged, so retries come straight back.
        # Counting them would let hourly rejections use up the daily limit.
        release_user_otp_limit(user_id)
    return exceeded


def release_user_otp_limit(user_id: int):
    """Take back an OTP counted by hit_user_otp_limit that was then not sent."""
    release(f"otp:user:{user_id}", _user_otp_limits())


def _user_otp_limits() -> list[Limit]:
    return [
        Limit(config.OTP_USER_HOURLY_LIMIT, HOUR),
        Limit(config.OTP_USER_DAILY_LIMIT, DAY),
    ]


def hit_number_limit(number: PhoneNumber, channel: str) -> Exceeded | None:
    """Count one send to the number. Every channel shares the count; `channel` is only logged."""
    return hit(
        _number_key(number),
        _number_limits(),
        log_fields={
            "scope": channel,
            "kind": "number",
            "country_code": number.country_code,
            "number_ending": number.as_e164[-3:],
        },
    )


def release_number_limit(number: PhoneNumber):
    """Take back a send counted by hit_number_limit that was then not sent."""
    release(key=_number_key(number), limits=_number_limits())


def _number_key(number: PhoneNumber) -> str:
    return f"sms:number:{number.as_e164}"


def _number_limits() -> list[Limit]:
    return [
        Limit(config.SMS_NUMBER_HOURLY_LIMIT, HOUR),
        Limit(config.SMS_NUMBER_DAILY_LIMIT, DAY),
    ]
