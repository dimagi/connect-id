"""Identity Services' data in PersonalID (07 §2): tenants, vaults and their transport keys, Applications with their
members and model resources, the action ledger and what hangs off it, vault commands, withdrawal events, and the
servers allowed to call the identity API.

Section references such as "07 §2.2" are to the Identity Services design record: 02 is the concept review, 04 the
work units, 05 the action protocol, 07 the server APIs and 08 the threat model. D-numbers are its decisions
(02 §5), R-numbers its data-handling requirements (02 §3.1), and P1a, P2b, PR1a and OPS6 are units in 04 §5.

- **Every row of identity data names its tenant and vault** (07 §2.2, D47 item 9), so a tenant's or vault's data
  can be listed and removed by hand. `VaultScoped` fills both in from the row's parent and refuses copies that
  disagree with it. Composite foreign keys (migration 0001) hold the same rule for writes that skip `save()`,
  and keep the other cross-row links inside one Application or vault. The exceptions are `Tenant`, `Resource`,
  `IdentityClient` and `IdentitySlug` (which reaches them through its action). `Vault` names just its tenant. A
  `SubmissionRejection` whose Application is unknown names neither (07 §2.2).
- **Nothing here holds an envelope** (D21). The ledger keeps only its SHA-256 and size. Of the tables a
  submission writes, only `ActionMetadata.text` is wide enough for one. `tests/test_schema.py` checks the
  migrated schema.
- **Composite IDs are opaque** (D5a). Action IDs and vault keys are stored as given and never parsed. The ID loop
  (P2a) reserves their slugs in `IdentitySlug`.
- **FKs are PROTECT** (07 §2.4). Identity data is kept for the PoC and removed only by hand. The one exception is
  a rejection's link to the earlier action of a collision, which may be another tenant's (`SubmissionRejection`).
"""

import uuid

from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import FieldDoesNotExist, ImproperlyConfigured
from django.db import IntegrityError, models, transaction
from django.db.models import F, Func, Q, Value
from django.db.models.functions import Length
from django.db.models.lookups import Exact, IsNull, LessThanOrEqual, Regex
from django.db.models.signals import class_prepared
from django.utils import timezone
from oauth2_provider.generators import generate_client_id

from identity import ids

COMPOSITE_ID_LENGTH = 64  # action IDs and vault keys (05 §1.2)
KID_LENGTH = 64
SHA256_LENGTH = 64  # lowercase hex
CODE_LENGTH = 40  # result, rejection and flag codes (05 §6)
COMMAND_LENGTH = 40  # command names (07 §6.2)
REF_LENGTH = 64  # case IDs and consent references (05 §1.1, §2)
REASON_CODE_LENGTH = 64  # delete reasons (05 §3.3) and other reason codes
LABEL_LENGTH = 64  # short labels, such as an identity client's environment
EXTERNAL_REF_LENGTH = 128
NAME_LENGTH = 255
NOTE_LENGTH = 200  # free text kept beside a change, never sent (07 §6.2)
CHOICE_LENGTH = 16
ALG_LENGTH = 32
RESOURCE_NAME_LENGTH = 64  # a model bundle's name and version (05 §8)
CLIENT_ID_LENGTH = 100  # as django-oauth-toolkit's client IDs
SECRET_HASH_LENGTH = 128  # as Django's password hashes
METADATA_MAX_LENGTH = 16 * 1024  # 05 §4
MAX_FLAGS = 8

CODE_CHAR = "[A-Z0-9_]"
CODE = rf"[A-Z]{CODE_CHAR}{{0,{CODE_LENGTH - 1}}}"
COMMAND_NAME = rf"[a-z][a-z_]{{0,{COMMAND_LENGTH - 1}}}"
# 05 §4's canonical metadata text is printable ASCII throughout, so its length in characters is its size in bytes.
PRINTABLE_ASCII = r"[ -~]*"

# Who may issue what (07 §6.2): an identity client only provisions. Every other command is a PersonalID admin's.
CLIENT_COMMANDS = ("create_vault", "register_application", "register_model")

# A new member's uaid is minted again if it collides (07 §2.1). With 50 random bits, a second try is already
# vanishingly rare.
UAID_MINT_ATTEMPTS = 5
MEMBER_UAID_UNIQUE = "identity_member_uaid_unique"

# An action carrying flags, such as ID_COLLISION. The ledger's partial index uses the same predicate.
FLAGGED = ~Q(flags=[])


def _matches(field, pattern):
    return Q(**{f"{field}__regex": ids.db_pattern(pattern)})


def _exactly_one(a, b):
    return Q(**{f"{a}__isnull": False, f"{b}__isnull": True}) | Q(**{f"{a}__isnull": True, f"{b}__isnull": False})


def _joined_flags(separator):
    """The ledger's flags joined into one string, a NULL element written as "*"."""
    return Func(F("flags"), Value(separator), Value("*"), function="array_to_string", output_field=models.TextField())


def _flags_function(function):
    return Func(F("flags"), function=function, output_field=models.IntegerField())


# How many flags there are, counting every element. PostgreSQL accepts a multidimensional value in an array
# column, and array_length(flags, 1), which Django's `__len` compiles to, counts only the first dimension.
FLAGS_COUNT = _flags_function("cardinality")
# The flags are a list: one dimension, or none when empty (array_ndims is null for an empty array).
FLAGS_ARE_A_LIST = IsNull(_flags_function("array_ndims"), True) | Exact(_flags_function("array_ndims"), 1)


def default_id_schemes():
    return ["uk-1"]


class VaultState(models.TextChoices):
    PENDING_KEYS = "pending_keys"
    ACTIVE = "active"
    REMOVED = "removed"


class VaultEnvironment(models.TextChoices):
    PRODUCTION = "production"
    STAGING = "staging"
    LOCAL = "local"


class ApplicationStatus(models.TextChoices):
    PROVISIONING = "provisioning"
    ON = "on"
    DRAINING = "draining"
    OFF = "off"


class MemberRole(models.TextChoices):
    WORKER = "worker"


class ActionType(models.TextChoices):
    ENROLL = "enroll"
    VERIFY = "verify"
    DELETE = "delete"


class ActionState(models.TextChoices):
    """The ledger's states (07 §2.3). Rows never move backwards."""

    RECEIVED = "received"
    ENQUEUED = "enqueued"
    PROCESSED = "processed"
    REJECTED = "rejected"


class SlugRole(models.TextChoices):
    ACTION_ID = "action_id"
    VAULT_KEY = "vault_key"


class ResultStatus(models.TextChoices):
    OK = "ok"
    REJECTED = "rejected"
    ERROR = "error"


class CommandState(models.TextChoices):
    PENDING = "pending"
    SENT = "sent"
    ACKNOWLEDGED = "acknowledged"
    FAILED = "failed"


class WithdrawalKind(models.TextChoices):
    WITHDRAWN = "withdrawn"
    REINSTATED = "reinstated"


class WithdrawalSource(models.TextChoices):
    DEVICE = "device"
    ADMIN = "admin"


class ScopeMismatchError(ValueError):
    """A row names a tenant or vault other than its parent's, or links to a row outside its scope."""


class IdentityClient(models.Model):
    """A server allowed to call the identity API, with its own secret and permissions (07 §4.1, D47 item 1).

    The secret is shown once, when P3 creates the client, and kept only as a `GeneratedSecretHasher` hash
    (`users.hashers.make_secret_password`). Admin lists neither.
    """

    name = models.CharField(max_length=NAME_LENGTH)
    client_id = models.CharField(max_length=CLIENT_ID_LENGTH, unique=True, default=generate_client_id, editable=False)
    secret_hash = models.CharField(max_length=SECRET_HASH_LENGTH, editable=False)
    # Such as "connect-production". Only Connect production is registered (D47 item 2).
    environment = models.CharField(max_length=LABEL_LENGTH)
    can_provision = models.BooleanField(default=False)
    can_manage_members = models.BooleanField(default=False)
    can_read_results = models.BooleanField(default=False)
    can_read_withdrawals = models.BooleanField(default=False)
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return self.name


class ProvisionedByClient(models.Model):
    """A row an identity client provisions (07 §4.2), or a superuser makes by hand, with `external_ref` as its
    idempotency key: one row per client and ref (07 §2.2). A plain unique constraint treats every null
    `created_by` as distinct, so the rows made by hand get a constraint of their own.
    """

    external_ref = models.CharField(max_length=EXTERNAL_REF_LENGTH)
    # Null when made by hand in PersonalID.
    created_by = models.ForeignKey(
        IdentityClient, on_delete=models.PROTECT, null=True, blank=True, related_name="%(class)ss"
    )

    class Meta:
        abstract = True
        constraints = [
            models.UniqueConstraint(
                fields=["created_by", "external_ref"], name="identity_%(class)s_external_ref_per_client"
            ),
            models.UniqueConstraint(
                fields=["external_ref"],
                condition=Q(created_by__isnull=True),
                name="identity_%(class)s_external_ref_by_hand",
            ),
        ]


class Tenant(ProvisionedByClient):
    """One per Connect organisation (D37). Its `external_ref` is `connect:org:<pk>`."""

    tenant_id = models.CharField(
        max_length=ids.TENANT_ID.length, unique=True, default=ids.new_tenant_id, editable=False
    )
    name = models.CharField(max_length=NAME_LENGTH)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta(ProvisionedByClient.Meta):
        constraints = [
            *ProvisionedByClient.Meta.constraints,
            models.CheckConstraint(
                name="identity_tenant_id_format", condition=_matches("tenant_id", ids.TENANT_ID.pattern)
            ),
        ]

    def __str__(self):
        return f"{self.name} ({self.tenant_id})"


class Vault(models.Model):
    """One data container in the vault service, holding its own keys (D19). It names just its tenant.

    `environment` is the vault account it lives in. A vault becomes `removed` only on the vault's `vault_removed`
    event (07 §6.3).
    """

    vault_id = models.CharField(max_length=ids.VAULT_ID.length, unique=True, default=ids.new_vault_id, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="vaults")
    state = models.CharField(max_length=CHOICE_LENGTH, choices=VaultState.choices, default=VaultState.PENDING_KEYS)
    environment = models.CharField(max_length=CHOICE_LENGTH, choices=VaultEnvironment.choices)
    created_at = models.DateTimeField(default=timezone.now)
    activated_at = models.DateTimeField(null=True, blank=True)
    removed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="identity_vault_id_format", condition=_matches("vault_id", ids.VAULT_ID.pattern)
            ),
            # What the composite foreign keys of the rows under a vault reference.
            models.UniqueConstraint(fields=["id", "tenant"], name="identity_vault_scope"),
        ]

    def __str__(self):
        return self.vault_id

    @property
    def scope(self):
        """The tenant and vault that a row under this vault names."""
        return self.tenant_id, self.pk


class VaultScoped(models.Model):
    """A row of identity data that names its tenant and vault directly (07 §2.2, D47 item 9).

    Both are copies of what the row's parent names: the foreign key named by `scope_from`, whose model has a
    `scope`. `save()` fills in a missing copy and refuses one that differs, so writers set only the parent. A
    row whose parent moves to another tenant or vault is refused the same way. Each save reads the parent, a
    query when it isn't loaded already. `bulk_create`, `update()` and SQL skip `save()`; for them the composite
    foreign keys in migration 0001 hold the rule, so every scoped table needs one there.

    `_check_links()` is for any other rule a row's links must keep that a constraint can't state.

    Reverse accessors are the model's name plus "s", such as `vault.applications`.
    """

    scope_from = None

    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="%(class)ss")
    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, related_name="%(class)ss")

    class Meta:
        abstract = True

    @property
    def scope(self):
        """The tenant and vault that a row under this one names."""
        return self.tenant_id, self.vault_id

    def save(self, *args, **kwargs):
        self._take_scope_from_parent()
        self._check_links()
        super().save(*args, **kwargs)

    def _take_scope_from_parent(self):
        parent_field = self._meta.get_field(self.scope_from)
        if getattr(self, parent_field.attname) is None:
            expected = (None, None)
        else:
            expected = getattr(self, self.scope_from).scope
        for attname, value in zip(("tenant_id", "vault_id"), expected):
            current = getattr(self, attname)
            if current is None:
                setattr(self, attname, value)
            elif current != value:
                raise ScopeMismatchError(
                    f"{type(self).__name__}.{attname} is {current}, but its {self.scope_from} names {value}"
                )

    def _check_links(self):
        pass


def _names_its_parent(model):
    """Whether the model's `scope_from` names a foreign key or one-to-one field on it."""
    try:
        field = model._meta.get_field(model.scope_from or "")
    except FieldDoesNotExist:
        return False
    return bool(field.many_to_one or field.one_to_one)


def _check_scope_from(sender, **kwargs):
    """Refuse a scoped model whose `scope_from` doesn't name a foreign key, when the model is defined."""
    if issubclass(sender, VaultScoped) and not _names_its_parent(sender):
        raise ImproperlyConfigured(
            f"{sender.__name__}.scope_from must name the foreign key to its parent, not {sender.scope_from!r}"
        )


class_prepared.connect(_check_scope_from)


class TransportKey(VaultScoped):
    """A vault's public transport key, as the vault publishes it (07 §6.3). A vault has at most one unretired key:
    a key is retired only after a compromise (D35), and its replacement is published after that.
    """

    scope_from = "vault"

    kid = models.CharField(max_length=KID_LENGTH, unique=True)
    alg = models.CharField(max_length=ALG_LENGTH)  # the key's own algorithm, RSA-OAEP-256
    public_key = models.TextField()  # SubjectPublicKeyInfo DER, base64url
    # Reserved (D46): null until signed transport keys are built. Text, not JSON, so it can be served byte for
    # byte as the vault publishes it (07 §3.2).
    signature = models.TextField(null=True, blank=True)
    published_at = models.DateTimeField()
    retired_at = models.DateTimeField(null=True, blank=True)
    retire_reason = models.CharField(max_length=NOTE_LENGTH, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(name="identity_transport_kid_format", condition=_matches("kid", ids.TRANSPORT_KID)),
            models.UniqueConstraint(
                fields=["vault"],
                condition=Q(retired_at__isnull=True),
                name="identity_one_unretired_transport_key_per_vault",
            ),
        ]

    def __str__(self):
        return self.kid

    def _check_links(self):
        if self.vault_id is None:
            return
        vault_id = self.vault.vault_id
        if not self.kid.startswith(ids.transport_kid_prefix(vault_id)):
            raise ScopeMismatchError(f"TransportKey {self.kid} isn't a key of vault {vault_id}")


class Resource(models.Model):
    """A model bundle (05 §8), immutable once created. Model files and thresholds are always uploaded, never
    committed (D50 A5). Its `palm_model.json` carries the model's default threshold (D49).
    """

    resource_id = models.CharField(
        max_length=ids.RESOURCE_ID.length, unique=True, default=ids.new_resource_id, editable=False
    )
    name = models.CharField(max_length=RESOURCE_NAME_LENGTH)
    version = models.CharField(max_length=RESOURCE_NAME_LENGTH)
    bundle_sha256 = models.CharField(max_length=SHA256_LENGTH, unique=True)
    model_sha256 = models.CharField(max_length=SHA256_LENGTH)
    manifest_text = models.TextField()  # the exact published bytes
    files = models.JSONField(default=list)  # name, role, sha256 and size of each
    size = models.PositiveBigIntegerField()  # the files' total
    requires = models.JSONField(default=dict)
    provenance = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="identity_resource_id_format", condition=_matches("resource_id", ids.RESOURCE_ID.pattern)
            ),
            models.UniqueConstraint(fields=["name", "version"], name="identity_resource_name_version"),
        ]

    def __str__(self):
        return f"{self.name} {self.version}"


class Application(VaultScoped, ProvisionedByClient):
    """Identity Services config for one Connect opportunity, with its own vault or an existing one (D37). Its
    `external_ref` is `connect:opportunity:<uuid>`.

    `provisioning` until its vault's keys publish, then `on` (D47 item 3). `draining` and `off` are set in admin
    only (D42, D47 item 4). `modalities` holds the capture values (OPS6).
    """

    scope_from = "vault"

    application_id = models.CharField(
        max_length=ids.APPLICATION_ID.length, unique=True, default=ids.new_application_id, editable=False
    )
    name = models.CharField(max_length=NAME_LENGTH)
    status = models.CharField(
        max_length=CHOICE_LENGTH, choices=ApplicationStatus.choices, default=ApplicationStatus.PROVISIONING
    )
    status_changed_at = models.DateTimeField(default=timezone.now)
    id_schemes = models.JSONField(default=default_id_schemes)
    modalities = models.JSONField(default=list, blank=True)
    resources = models.ManyToManyField(
        Resource, through="ApplicationResource", blank=True, related_name="applications"
    )

    class Meta(ProvisionedByClient.Meta):
        constraints = [
            *ProvisionedByClient.Meta.constraints,
            models.CheckConstraint(
                name="identity_application_id_format",
                condition=_matches("application_id", ids.APPLICATION_ID.pattern),
            ),
            models.UniqueConstraint(fields=["id", "tenant", "vault"], name="identity_application_scope"),
        ]

    def __str__(self):
        return f"{self.name} ({self.application_id})"


class ApplicationResource(VaultScoped):
    """An Application's link to a model resource (07 §2.2's `resources`). Each link is a row of its own, so a unit
    can act when one is made (P4 sends `register_model`, 07 §6.2) and keep data about it.

    Link by creating one of these: `application.resources.add()` skips `save()`, so it wouldn't name the scope.
    """

    scope_from = "application"

    application = models.ForeignKey(Application, on_delete=models.PROTECT, related_name="resource_links")
    resource = models.ForeignKey(Resource, on_delete=models.PROTECT, related_name="application_links")
    linked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["application", "resource"], name="identity_application_resource_once"),
        ]

    def __str__(self):
        return f"{self.application} — {self.resource}"


class ApplicationMember(VaultScoped):
    """A PersonalID user's membership of an Application, and their `uaid` in it.

    The `uaid` is minted when the membership is first saved (05 §1.1). Membership rows are never deleted, so a
    `uaid` is never reused. Re-adding a revoked member clears `revoked_at` and keeps the `uaid`.
    """

    scope_from = "application"

    application = models.ForeignKey(Application, on_delete=models.PROTECT, related_name="members")
    # The PersonalID account, never the phone number (02 §2.5).
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="identity_memberships")
    uaid = models.CharField(max_length=ids.UAID_CHARS, editable=False)
    role = models.CharField(max_length=CHOICE_LENGTH, choices=MemberRole.choices, default=MemberRole.WORKER)
    joined_at = models.DateTimeField(default=timezone.now)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(max_length=NOTE_LENGTH, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["uaid"], name=MEMBER_UAID_UNIQUE),
            models.CheckConstraint(name="identity_member_uaid_format", condition=_matches("uaid", ids.UAID)),
            models.UniqueConstraint(fields=["application", "user"], name="identity_member_once_per_application"),
            # What the ledger's composite foreign key to its submitter references.
            models.UniqueConstraint(fields=["id", "application"], name="identity_member_application"),
        ]

    def __str__(self):
        return self.uaid

    def save(self, *args, **kwargs):
        if self.uaid:
            return super().save(*args, **kwargs)
        for attempt in range(1, UAID_MINT_ATTEMPTS + 1):
            self.uaid = ids.new_uaid()
            try:
                with transaction.atomic():
                    return super().save(*args, **kwargs)
            except IntegrityError as error:
                is_uaid_collision = _violated_constraint(error) == MEMBER_UAID_UNIQUE
                if not is_uaid_collision or attempt == UAID_MINT_ATTEMPTS:
                    # Clear it, so a later save() mints afresh rather than retrying this value.
                    self.uaid = ""
                    raise


def _violated_constraint(error):
    """The constraint PostgreSQL names for this IntegrityError (psycopg's diagnostics), or None."""
    return getattr(getattr(error.__cause__, "diag", None), "constraint_name", None)


class IdentityAction(VaultScoped):
    """The ledger: one row per action PersonalID accepted (07 §2.2, §2.3).

    There is no envelope column (D21). The header fields are copies from the parsed protected header, and the
    envelope is known only by its SHA-256 and size. `flags` holds codes such as `ID_COLLISION`: an array of at
    most `MAX_FLAGS` codes rather than JSON, so that no ledger column can hold an envelope. Its submitter is a
    member of its Application (a composite foreign key in migration 0001).
    """

    scope_from = "application"

    action_id = models.CharField(max_length=COMPOSITE_ID_LENGTH, unique=True)
    type = models.CharField(max_length=CHOICE_LENGTH, choices=ActionType.choices)
    application = models.ForeignKey(Application, on_delete=models.PROTECT, related_name="actions")
    submitter = models.ForeignKey(ApplicationMember, on_delete=models.PROTECT, related_name="submitted_actions")
    vault_key = models.CharField(max_length=COMPOSITE_ID_LENGTH)
    kid = models.CharField(max_length=KID_LENGTH)
    model_sha256 = models.CharField(max_length=SHA256_LENGTH, null=True, blank=True)
    meta_sha256 = models.CharField(max_length=SHA256_LENGTH, null=True, blank=True)
    envelope_sha256 = models.CharField(max_length=SHA256_LENGTH)
    envelope_size = models.PositiveIntegerField()
    form_instance_id = models.UUIDField()
    case_id = models.CharField(max_length=REF_LENGTH)
    consent_ref = models.CharField(max_length=REF_LENGTH, null=True, blank=True)
    device_created_at = models.DateTimeField()
    # Set once, at the first receipt. It judges `kid` validity and the 14-day grace (D35).
    received_at = models.DateTimeField(default=timezone.now)
    enqueued_at = models.DateTimeField(null=True, blank=True)
    processed_at = models.DateTimeField(null=True, blank=True)
    state = models.CharField(max_length=CHOICE_LENGTH, choices=ActionState.choices, default=ActionState.RECEIVED)
    # The vault's status, exactly.
    result_status = models.CharField(max_length=CHOICE_LENGTH, choices=ResultStatus.choices, null=True, blank=True)
    result_code = models.CharField(max_length=CODE_LENGTH, null=True, blank=True)
    flags = ArrayField(models.CharField(max_length=CODE_LENGTH), default=list, blank=True)
    withdrawn_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["vault", "vault_key"], name="identity_action_vault_key"),
            models.Index(fields=["application", "received_at"], name="identity_action_app_received"),
            models.Index(fields=["consent_ref"], name="identity_action_consent_ref"),
            models.Index(fields=["state", "received_at"], name="identity_action_state_received"),
            models.Index(fields=["received_at"], condition=FLAGGED, name="identity_action_flagged"),
        ]
        constraints = [
            models.CheckConstraint(
                name="identity_action_flags_bounded",
                condition=FLAGS_ARE_A_LIST & LessThanOrEqual(FLAGS_COUNT, MAX_FLAGS),
            ),
            # Every element is a code. Joined with nothing, the flags hold only code characters, so no element
            # holds a space; joined with spaces, they then split into codes exactly.
            models.CheckConstraint(
                name="identity_action_flags_are_codes",
                condition=Exact(FLAGS_COUNT, 0)
                | (
                    Regex(_joined_flags(""), ids.db_pattern(f"{CODE_CHAR}+"))
                    & Regex(_joined_flags(" "), ids.db_pattern(f"{CODE}( {CODE})*"))
                ),
            ),
            # What the composite foreign keys of its metadata, its result and withdrawal events reference.
            models.UniqueConstraint(fields=["id", "tenant", "vault"], name="identity_action_scope"),
            models.UniqueConstraint(fields=["id", "application"], name="identity_action_application"),
        ]

    def __str__(self):
        return self.action_id


class IdentitySlug(models.Model):
    """The slug registry: every slug the ID loop has reserved, unique across roles and schemes (05 §1.3 step 6). An
    enrolment reserves its action ID's slug and its new vault key's.

    Lookups use full IDs, never slugs alone (D32). `full_id` is indexed so admin can show an ID's slug by looking
    it up by its full ID, without parsing it (D5a, D5c).
    """

    slug = models.UUIDField(primary_key=True)
    full_id = models.CharField(max_length=COMPOSITE_ID_LENGTH)
    role = models.CharField(max_length=CHOICE_LENGTH, choices=SlugRole.choices)
    action = models.ForeignKey(IdentityAction, on_delete=models.PROTECT, related_name="slugs")

    class Meta:
        indexes = [models.Index(fields=["full_id"], name="identity_slug_full_id")]

    def __str__(self):
        return str(self.slug)


class ActionMetadata(VaultScoped):
    """The metadata document submitted with an enrol or verify (05 §4). Kept as the exact text, not JSON, so
    `meta_sha256` stays checkable, and in its own table so the ledger stays narrow.
    """

    scope_from = "action"

    action = models.OneToOneField(IdentityAction, on_delete=models.PROTECT, related_name="metadata")
    ver = models.PositiveSmallIntegerField()
    text = models.TextField()

    class Meta:
        verbose_name_plural = "action metadata"
        constraints = [
            # Backstops for P2b's checks of 05 §4's canonical text and its 16 KiB. Printable ASCII is one byte a
            # character, so the length check counts bytes.
            models.CheckConstraint(
                name="identity_metadata_text_printable_ascii", condition=_matches("text", PRINTABLE_ASCII)
            ),
            models.CheckConstraint(
                name="identity_metadata_text_size", condition=LessThanOrEqual(Length("text"), METADATA_MAX_LENGTH)
            ),
        ]


class ActionResult(VaultScoped):
    """The vault's result for an action, as received (05 §6). Scores and `verify.pairs` live here and nowhere else
    in PersonalID (08 §7).
    """

    scope_from = "action"

    action = models.OneToOneField(IdentityAction, on_delete=models.PROTECT, related_name="result")
    ver = models.PositiveSmallIntegerField()
    status = models.CharField(max_length=CHOICE_LENGTH, choices=ResultStatus.choices)
    code = models.CharField(max_length=CODE_LENGTH, null=True, blank=True)
    processed_at = models.DateTimeField()  # the vault's clock
    result = models.JSONField()
    received_from_vault_at = models.DateTimeField(default=timezone.now)


class SubmissionRejection(VaultScoped):
    """A submission refused after authentication (07 §3.3). It holds no payload.

    Its tenant and vault are null exactly when its Application is unknown, the one exception to 07 §2.2's rule;
    such a row is associable only with its user. Flagged rows are forwarded to the vault as flag notices (07 §6.2,
    D47 item 7).
    """

    scope_from = "application"

    # VaultScoped's, made nullable for a rejection whose Application is unknown.
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, null=True, blank=True, related_name="%(class)ss")
    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, null=True, blank=True, related_name="%(class)ss")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    application = models.ForeignKey(
        Application, on_delete=models.PROTECT, null=True, blank=True, related_name="rejections"
    )
    # Kept only if it passes the ID loop's step 1.
    claimed_action_id = models.CharField(max_length=COMPOSITE_ID_LENGTH, null=True, blank=True)
    type = models.CharField(max_length=CHOICE_LENGTH, choices=ActionType.choices, null=True, blank=True)
    code = models.CharField(max_length=CODE_LENGTH)
    flagged = models.BooleanField(default=False)
    # The earlier action of a collision. Slugs are unique across every tenant (D32), so it may be another
    # tenant's. Its full ID is kept as a value, which the flag notice sends, and the link is cleared rather than
    # blocking the removal of that tenant's rows.
    related_action = models.ForeignKey(
        IdentityAction, on_delete=models.SET_NULL, null=True, blank=True, related_name="related_rejections"
    )
    related_action_full_id = models.CharField(max_length=COMPOSITE_ID_LENGTH, null=True, blank=True)
    envelope_sha256 = models.CharField(max_length=SHA256_LENGTH, null=True, blank=True)
    received_at = models.DateTimeField(default=timezone.now)
    flag_id = models.UUIDField(unique=True, null=True, blank=True)
    flag_sent_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="identity_rejection_scoped_iff_application_known",
                condition=Q(application__isnull=True, tenant__isnull=True, vault__isnull=True)
                | Q(application__isnull=False, tenant__isnull=False, vault__isnull=False),
            ),
        ]


class VaultCommand(VaultScoped):
    """A command sent to a vault, with who issued it and why (R8; 07 §6.2). The vault processes each `command_id`
    once (D47 item 10c).

    Exactly one issuer is set: a PersonalID admin or an identity client, the inbox message's `issued_by.kind`. An
    identity client issues only `CLIENT_COMMANDS`. `note` stays here and is never sent.
    """

    scope_from = "vault"

    command_id = models.UUIDField(unique=True, default=uuid.uuid4, editable=False)
    command = models.CharField(max_length=COMMAND_LENGTH)
    args = models.JSONField(default=dict)
    issued_by_user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    issued_by_client = models.ForeignKey(
        IdentityClient, on_delete=models.PROTECT, null=True, blank=True, related_name="commands"
    )
    reason = models.CharField(max_length=REASON_CODE_LENGTH, blank=True)
    note = models.CharField(max_length=NOTE_LENGTH, blank=True)
    state = models.CharField(max_length=CHOICE_LENGTH, choices=CommandState.choices, default=CommandState.PENDING)
    # The inbox message's `issued_at`, and the age the re-send task (P1b) judges an unsent command by.
    issued_at = models.DateTimeField(default=timezone.now)
    sent_at = models.DateTimeField(null=True, blank=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    result = models.JSONField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(name="identity_command_name_format", condition=_matches("command", COMMAND_NAME)),
            models.CheckConstraint(
                name="identity_command_one_issuer", condition=_exactly_one("issued_by_user", "issued_by_client")
            ),
            models.CheckConstraint(
                name="identity_command_client_provisions_only",
                condition=Q(issued_by_client__isnull=True) | Q(command__in=CLIENT_COMMANDS),
            ),
            # What a withdrawal event's composite foreign key to its source command references.
            models.UniqueConstraint(fields=["id", "tenant", "vault"], name="identity_command_scope"),
        ]

    def __str__(self):
        return f"{self.command} {self.command_id}"


class WithdrawalEvent(VaultScoped):
    """One entry in Connect's withdrawals feed (07 §4.5); `id` is the feed cursor.

    `source_action` or `source_command` is the device delete or admin delete it follows, or for a reinstatement,
    the delete that was undone. Exactly one is set, and it is in the event's Application (an action) or vault (a
    command): composite foreign keys in migration 0001.
    """

    scope_from = "application"

    application = models.ForeignKey(Application, on_delete=models.PROTECT, related_name="withdrawal_events")
    vault_key = models.CharField(max_length=COMPOSITE_ID_LENGTH)
    kind = models.CharField(max_length=CHOICE_LENGTH, choices=WithdrawalKind.choices)
    source = models.CharField(max_length=CHOICE_LENGTH, choices=WithdrawalSource.choices)
    source_action = models.ForeignKey(
        IdentityAction, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    source_command = models.ForeignKey(VaultCommand, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    reason = models.CharField(max_length=REASON_CODE_LENGTH, blank=True)
    occurred_at = models.DateTimeField()  # the vault's clock
    recorded_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="identity_withdrawal_one_source", condition=_exactly_one("source_action", "source_command")
            ),
        ]
