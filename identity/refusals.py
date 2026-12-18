"""A refused submission, which the ID loop (`identity.loop`) and a submission's other checks raise alike.

A refusal's `code` is identity-protocols' `Code` where the library refuses, and `SubmissionCode` where PersonalID
does itself. Both are strings. Each code's HTTP status, and whether it is flagged, come from identity-protocols' own
table of submission codes.
"""

from enum import StrEnum

from identity_protocols.resources import constant

_SUBMISSION_CODES = constant("codes")["submission"]["codes"]
# Each submission code's HTTP status.
HTTP_STATUS = {entry["code"]: entry["http"] for entry in _SUBMISSION_CODES}
# The refusals forwarded to the vault as flag notices.
FLAGGED = frozenset(entry["code"] for entry in _SUBMISSION_CODES if entry["flagged"])


class SubmissionCode(StrEnum):
    """The submission codes PersonalID raises itself, beside identity-protocols' `Code`."""

    # Slug uniqueness, which only the holder of the ledger can check.
    ID_COLLISION = "ID_COLLISION"
    REQUEST_TOO_LARGE = "REQUEST_TOO_LARGE"
    APPLICATION_UNAVAILABLE = "APPLICATION_UNAVAILABLE"
    KEY_UNKNOWN = "KEY_UNKNOWN"
    VAULT_UNAVAILABLE = "VAULT_UNAVAILABLE"
    # Not a refusal: the answer to a replay of an action already enqueued.
    DUPLICATE = "DUPLICATE"


class Refusal(Exception):
    """A refused submission, with its `code`. For a collision, `earlier` is the action that already holds
    the slug. Raises ValueError for a code that isn't a submission code, before anything is written."""

    def __init__(self, code, *, earlier=None):
        if code not in HTTP_STATUS:
            raise ValueError(f"not a submission code: {code}")
        super().__init__(code)
        self.code = code
        self.earlier = earlier

    @property
    def http_status(self):
        return HTTP_STATUS[self.code]

    @property
    def flagged(self):
        return self.code in FLAGGED
