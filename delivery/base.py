"""Types every delivery channel shares: the result of a send and the errors a send can raise."""

from dataclasses import dataclass


@dataclass(frozen=True)
class SendResult:
    vendor: str | None
    vendor_message_id: str | None
    skipped: bool = False  # true for test numbers


class SendError(Exception):
    """The vendor did not take the message. `vendor_error_code` is the vendor's own code, or None."""

    def __init__(self, vendor: str, message: str, vendor_error_code: str | None = None):
        code = f" [{vendor_error_code}]" if vendor_error_code is not None else ""
        super().__init__(f"{vendor}{code}: {message}")
        self.vendor = vendor
        self.vendor_error_code = vendor_error_code


class SendRateLimitedError(Exception):
    def __init__(self, retry_after_seconds: int):
        super().__init__(f"Send rate limited. Retry after {retry_after_seconds} seconds.")
        self.retry_after_seconds = retry_after_seconds


class CountryRateLimitedError(SendRateLimitedError):
    """The limit for this channel and country was reached. Unlike the number limit, other channels may still send."""


class CountryNotSupportedError(Exception):
    def __init__(self, country_code: int | None):
        super().__init__(f"Sending to country code {country_code} is not supported")
        self.country_code = country_code
