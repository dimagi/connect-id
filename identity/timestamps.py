"""Queue message timestamps: RFC 3339 in UTC ending in "Z" (05's conventions). PersonalID writes milliseconds and
reads 0 to 9 fractional digits, keeping microseconds.
"""

import re
from datetime import UTC, datetime

_TIMESTAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")


def format_timestamp(moment):
    utc = moment.astimezone(UTC)
    return f"{utc:%Y-%m-%dT%H:%M:%S}.{utc.microsecond // 1000:03d}Z"


def parse_timestamp(text):
    """Raises ValueError for anything but a UTC timestamp ending in "Z"."""
    match = _TIMESTAMP.fullmatch(text)
    if match is None:
        raise ValueError("not an RFC 3339 UTC timestamp")
    whole_seconds = datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    return whole_seconds.replace(microsecond=int((match[2] or "").ljust(6, "0")[:6]))
