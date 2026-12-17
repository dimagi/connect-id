"""A refused submission, which the ID loop (`identity.loop`) and a submission's other checks raise alike.

A refusal's `code` is identity-protocols' `Code` where the library refuses, and `SubmissionCode` where PersonalID
does itself. Both are strings.
"""

from enum import StrEnum


class SubmissionCode(StrEnum):
    """The submission codes PersonalID raises itself, beside identity-protocols' `Code`."""

    # Slug uniqueness, which only the holder of the ledger can check.
    ID_COLLISION = "ID_COLLISION"


class Refusal(Exception):
    """A refused submission, with its `code`. For a collision, `earlier` is the action that already holds
    the slug."""

    def __init__(self, code, *, earlier=None):
        super().__init__(code)
        self.code = code
        self.earlier = earlier
