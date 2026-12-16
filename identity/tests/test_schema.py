"""Only reviewed columns in the identity app can hold an envelope (07 §8; D21: the envelope lives only in request
memory and in the inbox message).

The check reads the migrated schema, not the models, so it covers what production gets. A compact JWE carries
its content key wrapped by the 3072-bit transport key (05 §5): 384 bytes, 512 base64url characters, and 342
even for a 2048-bit key. So a column that holds at most `MAX_SAFE_CHARS` characters can't hold one:

- boolean, date and time, numeric and UUID columns hold no text;
- a `character varying(n)` column holds n;
- an array of those holds its bound times n, and an array without a reviewed bound counts as wide;
- any other type, such as text, jsonb or bytea, counts as wide.
"""

import io
import re
from typing import NamedTuple

import pytest
from django.apps import apps
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction

from identity.factories import IdentityActionFactory
from identity.models import MAX_FLAGS, IdentityAction

pytestmark = pytest.mark.django_db

MAX_SAFE_CHARS = 341
FIXED_SIZE_CATEGORIES = {"B", "D", "N"}  # pg_type.typcategory: boolean, date and time, numeric
FIXED_SIZE_TYPES = {"uuid"}
ARRAY_CATEGORY = "A"

# Every text or JSON column wide enough to hold an envelope, and why none ever does. Adding one means adding it
# here, with its reason.
WIDE_COLUMNS = {
    ("identity_actionmetadata", "text"): (
        "the metadata document, checked against meta_sha256 and its allow-list schema before it is stored (P2b, 05 §4)"
    ),
    ("identity_actionresult", "result"): "the vault's result (05 §6), from the outbox (07 §6.3)",
    ("identity_application", "id_schemes"): "the Application's allowed ID schemes, default ['uk-1'] (05 §1.3)",
    ("identity_application", "modalities"): "the Application's capture values (OPS6), set in admin (07 §5)",
    ("identity_resource", "manifest_text"): "a model bundle's manifest, registered by P4's register_model_bundle",
    ("identity_resource", "files"): "the file list from a model bundle's manifest (P4)",
    ("identity_resource", "requires"): "the runtime needs from a model bundle's manifest (P4)",
    ("identity_resource", "provenance"): "the provenance from a model bundle's manifest (P4)",
    ("identity_transportkey", "public_key"): "a public key, published by the vault (07 §6.3)",
    ("identity_transportkey", "signature"): "reserved and null (D46); published by the vault (07 §6.3)",
    ("identity_vaultcommand", "args"): "a command's arguments, built by PersonalID (07 §6.2)",
    ("identity_vaultcommand", "result"): "the vault's command result (07 §6.3)",
}

# Array columns with a cardinality check, and that bound. test_arrays_are_bounded checks each.
BOUNDED_ARRAYS = {("identity_identityaction", "flags"): MAX_FLAGS}

# The tables a phone's submission writes to (07 §3.3 step 13, and refusals).
SUBMISSION_TABLES = {
    "identity_identityaction",
    "identity_identityslug",
    "identity_actionmetadata",
    "identity_submissionrejection",
}


class Column(NamedTuple):
    table: str
    name: str
    sql_type: str  # as format_type() writes it, such as "character varying(40)[]"
    category: str  # pg_type.typcategory
    type_name: str


def _tables():
    return [model._meta.db_table for model in apps.get_app_config("identity").get_models(include_auto_created=True)]


def _columns():
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT a.attrelid::regclass::text, a.attname, format_type(a.atttypid, a.atttypmod), t.typcategory,
                   t.typname
            FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
            WHERE a.attrelid = ANY(%s::regclass[]) AND a.attnum > 0 AND NOT a.attisdropped
            """,
            [_tables()],
        )
        return [Column(*row) for row in cursor.fetchall()]


def _max_chars(column):
    """How many characters the column can hold: 0 for a type that holds no text, None for no bound."""
    if column.category in FIXED_SIZE_CATEGORIES or column.type_name in FIXED_SIZE_TYPES:
        return 0
    varchar = re.fullmatch(r"character varying\((\d+)\)(\[\])?", column.sql_type)
    if varchar is None:
        return None
    width = int(varchar.group(1))
    if column.category != ARRAY_CATEGORY:
        return width
    bound = BOUNDED_ARRAYS.get((column.table, column.name))
    return None if bound is None else bound * width


def _can_hold_an_envelope(column):
    chars = _max_chars(column)
    return chars is None or chars > MAX_SAFE_CHARS


def test_every_identity_table_is_checked():
    assert {column.table for column in _columns()} == set(_tables())


def test_only_the_listed_columns_can_hold_an_envelope():
    wide = {(column.table, column.name) for column in _columns() if _can_hold_an_envelope(column)}
    assert wide == set(WIDE_COLUMNS)


def test_the_submission_path_has_one_wide_column_the_metadata_text():
    on_submission_path = {key for key in WIDE_COLUMNS if key[0] in SUBMISSION_TABLES}
    assert on_submission_path == {("identity_actionmetadata", "text")}


def test_the_ledger_keeps_only_the_envelopes_digest_and_size():
    named_for_envelope = {column.name for column in _columns() if "envelope" in column.name}
    assert named_for_envelope == {"envelope_sha256", "envelope_size"}


def test_the_column_kinds_are_read_from_the_type_category():
    kinds = {(column.table, column.name): _max_chars(column) for column in _columns()}
    assert kinds[("identity_identityaction", "envelope_size")] == 0
    assert kinds[("identity_identityaction", "received_at")] == 0
    assert kinds[("identity_identityaction", "form_instance_id")] == 0
    assert kinds[("identity_identityaction", "case_id")] == 64
    assert kinds[("identity_identityaction", "flags")] == MAX_FLAGS * 40
    assert kinds[("identity_actionresult", "result")] is None


def test_an_array_without_a_bound_counts_as_wide():
    column = Column("identity_identityaction", "other", "character varying(40)[]", ARRAY_CATEGORY, "_varchar")
    assert _can_hold_an_envelope(column)


def test_arrays_are_bounded():
    assert BOUNDED_ARRAYS == {("identity_identityaction", "flags"): MAX_FLAGS}
    action = IdentityActionFactory()
    with pytest.raises(IntegrityError), transaction.atomic():
        IdentityAction.objects.filter(pk=action.pk).update(flags=["FLAG"] * (MAX_FLAGS + 1))


def test_the_migrations_match_the_models():
    output = io.StringIO()
    try:
        call_command("makemigrations", "identity", "--check", "--dry-run", stdout=output)
    except SystemExit:
        pytest.fail(f"Model changes that migration 0001 doesn't have:\n{output.getvalue()}")
