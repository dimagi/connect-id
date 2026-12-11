from rest_framework import status
from rest_framework.exceptions import APIException

from users.const import ErrorCodes


class RecoveryPinNotSetError(Exception):
    pass


class RateLimitedError(Exception):
    def __init__(self, retry_after_seconds, by_country=False):
        self.retry_after_seconds = retry_after_seconds
        # The channel's limit for the number's country: another channel may still send.
        self.by_country = by_country
        super().__init__(f"Rate limited. Retry after {retry_after_seconds} seconds.")


class UnsupportedCountryError(APIException):
    """An OTP could not be sent because sending to the number's country is not supported."""

    status_code = status.HTTP_403_FORBIDDEN
    default_detail = {"error_code": ErrorCodes.UNSUPPORTED_COUNTRY}


class UnlockUserError(Exception):
    pass


class AccountLockedError(Exception):
    pass


class IncorrectBackupCodeError(Exception):
    def __init__(self, attempts_left):
        self.attempts_left = attempts_left
        super().__init__(f"Incorrect backup code. {attempts_left} attempts left.")


class IncorrectOTPError(Exception):
    def __init__(self, attempts_left):
        self.attempts_left = attempts_left
        super().__init__(f"Incorrect OTP. {attempts_left} attempts left.")


class OTPLimitExceededError(Exception):
    def __init__(self, retry_after_seconds):
        self.retry_after_seconds = retry_after_seconds
        super().__init__(f"OTP attempts exhausted. Retry after {retry_after_seconds} seconds.")
