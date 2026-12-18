import secrets
from uuid import uuid4

import factory
from django.utils import timezone
from factory.django import DjangoModelFactory

from identity import ids
from identity.models import (
    ActionMetadata,
    ActionResult,
    ActionType,
    Application,
    ApplicationMember,
    ApplicationResource,
    IdentityAction,
    IdentityClient,
    IdentitySlug,
    Resource,
    ResultStatus,
    SlugRole,
    SubmissionRejection,
    Tenant,
    TransportKey,
    Vault,
    VaultCommand,
    VaultEnvironment,
    WithdrawalEvent,
    WithdrawalKind,
    WithdrawalSource,
)
from users.factories import UserFactory
from users.hashers import make_secret_password

RSA_3072_SPKI_BYTES = 422  # the DER size of a 3072-bit RSA public key, as transport keys are
UUID_TEXT_LENGTH = 36


def sha256_hex():
    return secrets.token_hex(32)


class IdentityClientFactory(DjangoModelFactory):
    class Meta:
        model = IdentityClient

    name = factory.Sequence(lambda n: f"identity-client-{n}")
    secret_hash = factory.LazyFunction(lambda: make_secret_password(secrets.token_hex(32)))
    environment = "connect-production"


class TenantFactory(DjangoModelFactory):
    class Meta:
        model = Tenant

    name = factory.Faker("company")
    external_ref = factory.Sequence(lambda n: f"connect:org:{n}")


class VaultFactory(DjangoModelFactory):
    class Meta:
        model = Vault

    tenant = factory.SubFactory(TenantFactory)
    environment = VaultEnvironment.LOCAL


class TransportKeyFactory(DjangoModelFactory):
    class Meta:
        model = TransportKey

    vault = factory.SubFactory(VaultFactory)
    kid = factory.LazyAttribute(lambda o: f"{ids.transport_kid_prefix(o.vault.vault_id)}1")
    alg = "RSA-OAEP-256"
    public_key = factory.LazyFunction(lambda: secrets.token_urlsafe(RSA_3072_SPKI_BYTES))
    published_at = factory.LazyFunction(timezone.now)


class ResourceFactory(DjangoModelFactory):
    class Meta:
        model = Resource

    name = "palm-synthetic"
    version = factory.Sequence(lambda n: f"v{n}")
    bundle_sha256 = factory.LazyFunction(sha256_hex)
    model_sha256 = factory.LazyFunction(sha256_hex)
    manifest_text = "{}"
    size = 0


class ApplicationFactory(DjangoModelFactory):
    class Meta:
        model = Application

    vault = factory.SubFactory(VaultFactory)
    name = factory.Faker("catch_phrase")
    external_ref = factory.LazyFunction(lambda: f"connect:opportunity:{uuid4()}")


class ApplicationResourceFactory(DjangoModelFactory):
    class Meta:
        model = ApplicationResource

    application = factory.SubFactory(ApplicationFactory)
    resource = factory.SubFactory(ResourceFactory)


class ApplicationMemberFactory(DjangoModelFactory):
    class Meta:
        model = ApplicationMember

    application = factory.SubFactory(ApplicationFactory)
    user = factory.SubFactory(UserFactory)


def _uk1(member):
    """A `uk-1` ID as CommCare mints one: the member's uaid and a random UUID."""
    return f"uk-1-{member.uaid}-{uuid4()}"


class IdentityActionFactory(DjangoModelFactory):
    class Meta:
        model = IdentityAction

    application = factory.SubFactory(ApplicationFactory)
    submitter = factory.SubFactory(ApplicationMemberFactory, application=factory.SelfAttribute("..application"))
    type = ActionType.ENROLL
    action_id = factory.LazyAttribute(lambda o: _uk1(o.submitter))
    vault_key = factory.LazyAttribute(lambda o: _uk1(o.submitter))
    kid = factory.LazyAttribute(lambda o: f"{ids.transport_kid_prefix(o.application.vault.vault_id)}1")
    model_sha256 = factory.LazyFunction(sha256_hex)
    meta_sha256 = factory.LazyFunction(sha256_hex)
    envelope_sha256 = factory.LazyFunction(sha256_hex)
    envelope_size = 4096
    form_instance_id = factory.LazyFunction(uuid4)
    case_id = factory.Sequence(lambda n: f"case-{n}")
    consent_ref = factory.Sequence(lambda n: f"consent-{n}")
    device_created_at = factory.LazyFunction(timezone.now)


class IdentitySlugFactory(DjangoModelFactory):
    """Reserves the slug of an action's ID (or, with role=vault_key, of its vault key). `uk-1` defines the
    slug as the ID's final UUID; production code leaves that to the ID loop.
    """

    class Meta:
        model = IdentitySlug

    action = factory.SubFactory(IdentityActionFactory)
    role = SlugRole.ACTION_ID
    full_id = factory.LazyAttribute(
        lambda o: {SlugRole.ACTION_ID: o.action.action_id, SlugRole.VAULT_KEY: o.action.vault_key}[o.role]
    )
    slug = factory.LazyAttribute(lambda o: o.full_id[-UUID_TEXT_LENGTH:])


class ActionMetadataFactory(DjangoModelFactory):
    class Meta:
        model = ActionMetadata

    action = factory.SubFactory(IdentityActionFactory)
    ver = 1
    text = '{"ver":1}'


class ActionResultFactory(DjangoModelFactory):
    class Meta:
        model = ActionResult

    action = factory.SubFactory(IdentityActionFactory)
    ver = 1
    status = ResultStatus.OK
    processed_at = factory.LazyFunction(timezone.now)
    result = factory.LazyAttribute(lambda o: {"ver": 1, "status": o.status, "code": None})


class SubmissionRejectionFactory(DjangoModelFactory):
    class Meta:
        model = SubmissionRejection

    user = factory.SubFactory(UserFactory)
    application = factory.SubFactory(ApplicationFactory)
    code = "ID_NOT_OWNED"


class VaultCommandFactory(DjangoModelFactory):
    class Meta:
        model = VaultCommand

    vault = factory.SubFactory(VaultFactory)
    command = "create_vault"
    issued_by_user = factory.SubFactory(UserFactory)


class WithdrawalEventFactory(DjangoModelFactory):
    class Meta:
        model = WithdrawalEvent

    application = factory.SubFactory(ApplicationFactory)
    source_action = factory.SubFactory(
        IdentityActionFactory, application=factory.SelfAttribute("..application"), type=ActionType.DELETE
    )
    vault_key = factory.LazyAttribute(lambda o: o.source_action.vault_key)
    kind = WithdrawalKind.WITHDRAWN
    source = WithdrawalSource.DEVICE
    reason = "consent_withdrawn"
    occurred_at = factory.LazyFunction(timezone.now)
