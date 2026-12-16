"""The identifiers PersonalID mints for Identity Services, and the formats the models check (05 §1.1, 07 §2.1).

Every fact about a format is stated once here, and the models build their columns and check constraints from it.

- Tenant, vault, Application and resource IDs are a prefix, `_` and 26 lowercase Crockford base32 characters
  (130 random bits). A `uaid` is 10 of them (50 random bits). All come from `secrets`.
- Transport key IDs are minted by the vault: `<vault_id>:t<n>`, n a decimal integer from 1 with no leading zeros.
- Composite IDs (action IDs and vault keys) aren't here. Only the ID loop parses them (D5a, P2a), so the models
  keep them as opaque strings.

Each format is a bare pattern. `db_pattern` anchors it for a PostgreSQL check constraint, where `$` matches only
at the very end of the value.
"""

import secrets
from typing import NamedTuple

CROCKFORD_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"
CROCKFORD_CHAR = f"[{CROCKFORD_ALPHABET}]"
PUBLIC_ID_CHARS = 26
UAID_CHARS = 10


def _random_crockford(length):
    return "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(length))


class PublicId(NamedTuple):
    """An ID PersonalID mints and shows outside itself: a prefix, `_` and random Crockford characters."""

    prefix: str

    @property
    def pattern(self):
        return rf"{self.prefix}_{CROCKFORD_CHAR}{{{PUBLIC_ID_CHARS}}}"

    @property
    def length(self):
        return len(self.prefix) + 1 + PUBLIC_ID_CHARS

    def mint(self):
        return f"{self.prefix}_{_random_crockford(PUBLIC_ID_CHARS)}"


TENANT_ID = PublicId("tnt")
VAULT_ID = PublicId("vlt")
APPLICATION_ID = PublicId("app")
RESOURCE_ID = PublicId("res")

UAID = rf"{CROCKFORD_CHAR}{{{UAID_CHARS}}}"

TRANSPORT_KID_MARK = ":t"
TRANSPORT_KID = rf"{VAULT_ID.pattern}{TRANSPORT_KID_MARK}[1-9][0-9]*"


def transport_kid_prefix(vault_id):
    """What every transport key ID of this vault starts with."""
    return f"{vault_id}{TRANSPORT_KID_MARK}"


def db_pattern(pattern):
    return f"^{pattern}$"


# Model field defaults, which migrations reference by name.


def new_uaid():
    return _random_crockford(UAID_CHARS)


def new_tenant_id():
    return TENANT_ID.mint()


def new_vault_id():
    return VAULT_ID.mint()


def new_application_id():
    return APPLICATION_ID.mint()


def new_resource_id():
    return RESOURCE_ID.mint()
