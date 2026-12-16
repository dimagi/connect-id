import re
from contextlib import contextmanager
from operator import attrgetter
from unittest.mock import Mock
from uuid import uuid4

import pytest
from django.apps import apps
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError, connection, models, transaction
from django.test.utils import isolate_apps
from django.utils import timezone

from identity import ids
from identity.factories import (
    ActionMetadataFactory,
    ActionResultFactory,
    ApplicationFactory,
    ApplicationMemberFactory,
    ApplicationResourceFactory,
    IdentityActionFactory,
    IdentityClientFactory,
    IdentitySlugFactory,
    ResourceFactory,
    SubmissionRejectionFactory,
    TenantFactory,
    TransportKeyFactory,
    VaultCommandFactory,
    VaultFactory,
    WithdrawalEventFactory,
)
from identity.models import (
    CLIENT_COMMANDS,
    MAX_FLAGS,
    METADATA_MAX_LENGTH,
    UAID_MINT_ATTEMPTS,
    ApplicationMember,
    IdentityAction,
    IdentityClient,
    IdentitySlug,
    Resource,
    ScopeMismatchError,
    SlugRole,
    SubmissionRejection,
    Tenant,
    Vault,
    VaultScoped,
)
from users.factories import UserFactory

pytestmark = pytest.mark.django_db

# 07 §2.2's table, which is the full list (04 P1a), and the link behind its Application.resources.
SPEC_MODELS = {
    "Tenant",
    "Vault",
    "TransportKey",
    "Application",
    "ApplicationResource",
    "ApplicationMember",
    "Resource",
    "IdentitySlug",
    "IdentityAction",
    "ActionMetadata",
    "ActionResult",
    "SubmissionRejection",
    "VaultCommand",
    "WithdrawalEvent",
    "IdentityClient",
}
# The models that don't name a tenant and vault (07 §2.2). Vault names just its tenant.
UNSCOPED_MODELS = {Tenant, Resource, IdentityClient, IdentitySlug}


def identity_models():
    return list(apps.get_app_config("identity").get_models())


SCOPED_MODELS = [model for model in identity_models() if issubclass(model, VaultScoped)]

# A factory for each scoped model, and the path from its row to the vault it is under.
COPY_CASES = [
    (TransportKeyFactory, "vault"),
    (ApplicationFactory, "vault"),
    (VaultCommandFactory, "vault"),
    (ApplicationResourceFactory, "application.vault"),
    (ApplicationMemberFactory, "application.vault"),
    (IdentityActionFactory, "application.vault"),
    (SubmissionRejectionFactory, "application.vault"),
    (WithdrawalEventFactory, "application.vault"),
    (ActionMetadataFactory, "action.application.vault"),
    (ActionResultFactory, "action.application.vault"),
]
UNDER_AN_APPLICATION = [case for case in COPY_CASES if case[1] != "vault"]


def case_id(value):
    return getattr(value, "__name__", value)


@contextmanager
def refused():
    """The database refuses the write. The savepoint keeps the test's transaction usable afterwards."""
    with pytest.raises(IntegrityError), transaction.atomic():
        yield


def test_the_models_are_07s_list():
    assert {model.__name__ for model in identity_models()} == SPEC_MODELS


class TestMintedIds:
    @pytest.mark.parametrize(
        "mint, pattern",
        [
            (ids.new_uaid, ids.UAID),
            (ids.new_tenant_id, ids.TENANT_ID.pattern),
            (ids.new_vault_id, ids.VAULT_ID.pattern),
            (ids.new_application_id, ids.APPLICATION_ID.pattern),
            (ids.new_resource_id, ids.RESOURCE_ID.pattern),
        ],
    )
    def test_minted_ids_have_their_format(self, mint, pattern):
        minted = {mint() for _ in range(100)}
        assert len(minted) == 100
        assert all(re.fullmatch(pattern, value) for value in minted)

    def test_rows_get_their_ids_when_created(self):
        member = ApplicationMemberFactory()
        resource = ResourceFactory()
        application = member.application
        assert re.fullmatch(ids.UAID, member.uaid)
        assert re.fullmatch(ids.APPLICATION_ID.pattern, application.application_id)
        assert re.fullmatch(ids.VAULT_ID.pattern, application.vault.vault_id)
        assert re.fullmatch(ids.TENANT_ID.pattern, application.tenant.tenant_id)
        assert re.fullmatch(ids.RESOURCE_ID.pattern, resource.resource_id)

    @pytest.mark.parametrize(
        "factory, field, value",
        [
            (TenantFactory, "tenant_id", "tnt_" + "0" * 25),
            (TenantFactory, "tenant_id", "TNT_" + "0" * 26),
            (VaultFactory, "vault_id", "vlt_" + "u" * 26),
            (VaultFactory, "vault_id", "vlt_" + "0" * 25 + "\n"),
            (ApplicationFactory, "application_id", "app_" + "I" * 26),
            (ApplicationFactory, "application_id", "vlt_" + "0" * 26),
            (ResourceFactory, "resource_id", "res_" + "o" * 26),
        ],
    )
    def test_malformed_ids_are_refused(self, factory, field, value):
        with refused():
            factory(**{field: value})


class TestUaid:
    @pytest.mark.parametrize("uaid", ["01234567o9", "012345678", "ABCDEFGHJK", "abcdefghju", "abcdefghi ", ""])
    def test_malformed_uaid_is_refused(self, uaid):
        member = ApplicationMemberFactory()
        with refused():
            ApplicationMember.objects.filter(pk=member.pk).update(uaid=uaid)

    def test_uaid_is_unique(self):
        member = ApplicationMemberFactory()
        with refused():
            ApplicationMemberFactory(uaid=member.uaid)

    def test_uaid_is_unique_across_applications(self):
        member = ApplicationMemberFactory()
        other = ApplicationMemberFactory(user=member.user)
        assert other.application != member.application
        with refused():
            ApplicationMember.objects.filter(pk=other.pk).update(uaid=member.uaid)

    def test_a_colliding_uaid_is_minted_again(self, monkeypatch):
        taken = ApplicationMemberFactory().uaid
        mint = Mock(side_effect=[taken, "0123456789"])
        monkeypatch.setattr(ids, "new_uaid", mint)

        member = ApplicationMemberFactory()

        assert member.uaid == "0123456789"
        assert mint.call_count == 2
        member.refresh_from_db()
        assert member.uaid == "0123456789"

    def test_minting_gives_up_after_its_attempts(self, monkeypatch):
        taken = ApplicationMemberFactory().uaid
        mint = Mock(return_value=taken)
        monkeypatch.setattr(ids, "new_uaid", mint)
        member = ApplicationMemberFactory.build(application=ApplicationFactory(), user=UserFactory())

        with refused():
            member.save()

        assert mint.call_count == UAID_MINT_ATTEMPTS
        assert member.uaid == ""

    def test_other_integrity_errors_are_not_retried(self, monkeypatch):
        existing = ApplicationMemberFactory()
        mint = Mock(side_effect=ids.new_uaid)
        monkeypatch.setattr(ids, "new_uaid", mint)

        with refused():
            ApplicationMemberFactory(application=existing.application, user=existing.user)

        assert mint.call_count == 1

    def test_saving_again_keeps_the_uaid(self):
        member = ApplicationMemberFactory()
        uaid = member.uaid
        member.revoked_at = timezone.now()
        member.save()
        member.refresh_from_db()
        assert member.uaid == uaid


class TestExternalRef:
    @pytest.mark.parametrize("factory", [TenantFactory, ApplicationFactory])
    def test_unique_per_client(self, factory):
        client = IdentityClientFactory()
        factory(created_by=client, external_ref="connect:org:1")
        with refused():
            factory(created_by=client, external_ref="connect:org:1")

    @pytest.mark.parametrize("factory", [TenantFactory, ApplicationFactory])
    def test_another_client_may_use_the_same_ref(self, factory):
        factory(created_by=IdentityClientFactory(), external_ref="connect:org:1")
        factory(created_by=IdentityClientFactory(), external_ref="connect:org:1")
        factory(created_by=None, external_ref="connect:org:1")

    @pytest.mark.parametrize("factory", [TenantFactory, ApplicationFactory])
    def test_unique_among_rows_made_by_hand(self, factory):
        factory(created_by=None, external_ref="connect:org:1")
        with refused():
            factory(created_by=None, external_ref="connect:org:1")


class TestTransportKey:
    def test_one_unretired_key_per_vault(self):
        key = TransportKeyFactory()
        with refused():
            TransportKeyFactory(vault=key.vault, kid=f"{key.vault.vault_id}:t2")

    def test_a_retired_key_can_be_replaced(self):
        key = TransportKeyFactory(retired_at=timezone.now(), retire_reason="compromise")
        TransportKeyFactory(vault=key.vault, kid=f"{key.vault.vault_id}:t2")

    def test_each_vault_has_its_own_unretired_key(self):
        TransportKeyFactory()
        TransportKeyFactory()

    @pytest.mark.parametrize("kid", ["{vault_id}:t0", "{vault_id}:t01", "{vault_id}:r1", "{vault_id}", "t1"])
    def test_malformed_kid_is_refused(self, kid):
        vault = VaultFactory()
        key = TransportKeyFactory(vault=vault)
        with refused():
            type(key).objects.filter(pk=key.pk).update(kid=kid.format(vault_id=vault.vault_id))

    def test_a_key_names_its_own_vault(self):
        vault = VaultFactory()
        with pytest.raises(ScopeMismatchError, match="isn't a key of vault"):
            TransportKeyFactory(vault=vault, kid=f"{VaultFactory().vault_id}:t1")


class TestIdentitySlug:
    def test_slug_is_unique_across_roles(self):
        reserved = IdentitySlugFactory(role=SlugRole.ACTION_ID)
        other_action = IdentityActionFactory()
        with refused():
            IdentitySlug.objects.create(
                slug=reserved.slug, full_id=other_action.vault_key, role=SlugRole.VAULT_KEY, action=other_action
            )

    def test_slug_is_unique_within_a_role(self):
        reserved = IdentitySlugFactory(role=SlugRole.ACTION_ID)
        other_action = IdentityActionFactory()
        with refused():
            IdentitySlug.objects.create(
                slug=reserved.slug, full_id=other_action.action_id, role=SlugRole.ACTION_ID, action=other_action
            )

    def test_an_enrolment_reserves_both_slugs(self):
        action = IdentityActionFactory()
        IdentitySlugFactory(action=action, role=SlugRole.ACTION_ID)
        IdentitySlugFactory(action=action, role=SlugRole.VAULT_KEY)
        assert set(action.slugs.values_list("role", flat=True)) == {SlugRole.ACTION_ID, SlugRole.VAULT_KEY}


class TestTenantAndVault:
    """Every row of identity data names its tenant and vault (07 §2.2, D47 item 9)."""

    def test_every_model_is_scoped_or_listed_as_not(self):
        assert set(SCOPED_MODELS) | UNSCOPED_MODELS | {Vault} == set(identity_models())

    @pytest.mark.parametrize("model", SCOPED_MODELS, ids=case_id)
    def test_every_row_names_its_tenant_and_vault(self, model):
        for name, target in (("tenant", Tenant), ("vault", Vault)):
            field = model._meta.get_field(name)
            assert field.related_model is target
            assert field.db_index
            # Null only on a rejection whose Application is unknown (07 §2.2).
            assert field.null is (model is SubmissionRejection)

    def test_a_vault_names_its_tenant(self):
        field = Vault._meta.get_field("tenant")
        assert field.related_model is Tenant
        assert not field.null

    def test_every_scoped_model_has_a_copy_case(self):
        assert {factory._meta.model for factory, _ in COPY_CASES} == set(SCOPED_MODELS)

    @pytest.mark.parametrize("factory, vault_path", COPY_CASES, ids=case_id)
    def test_tenant_and_vault_are_copied_from_the_parent(self, factory, vault_path):
        row = factory()
        row.refresh_from_db()
        vault = attrgetter(vault_path)(row)
        assert row.vault == vault
        assert row.tenant == vault.tenant

    def test_a_matching_scope_may_be_passed(self):
        application = ApplicationFactory()
        member = ApplicationMemberFactory(application=application, tenant=application.tenant, vault=application.vault)
        assert (member.tenant, member.vault) == (application.tenant, application.vault)

    @pytest.mark.parametrize("field", ["tenant", "vault"])
    def test_a_scope_that_disagrees_with_the_parent_is_refused(self, field):
        application = ApplicationFactory()
        wrong = {"tenant": TenantFactory(), "vault": VaultFactory(tenant=application.tenant)}[field]

        with pytest.raises(ScopeMismatchError, match=f"ApplicationMember.{field}_id"):
            ApplicationMemberFactory(application=application, **{field: wrong})

        assert not ApplicationMember.objects.exists()

    def test_moving_a_row_to_another_vault_is_refused(self):
        member = ApplicationMemberFactory()
        member.application = ApplicationFactory()

        with pytest.raises(ScopeMismatchError):
            member.save()

    def test_moving_a_row_within_its_vault_keeps_its_scope(self):
        member = ApplicationMemberFactory()
        member.application = ApplicationFactory(vault=member.vault)
        member.save()
        member.refresh_from_db()
        assert (member.tenant, member.vault) == (member.application.tenant, member.application.vault)

    def test_a_rejection_for_an_unknown_application_names_neither(self):
        rejection = SubmissionRejectionFactory(application=None, code="APPLICATION_UNAVAILABLE")
        rejection.refresh_from_db()
        assert (rejection.tenant, rejection.vault) == (None, None)
        with pytest.raises(ScopeMismatchError):
            SubmissionRejectionFactory(application=None, tenant=TenantFactory())

    def test_a_rejection_is_scoped_exactly_when_its_application_is_known(self):
        scoped = SubmissionRejectionFactory()
        unscoped = SubmissionRejectionFactory(application=None)
        rejections = SubmissionRejection.objects
        with refused():
            rejections.filter(pk=scoped.pk).update(vault=None)
        with refused():
            rejections.filter(pk=scoped.pk).update(tenant=None)
        with refused():
            rejections.filter(pk=unscoped.pk).update(tenant=scoped.tenant)
        with refused():
            rejections.filter(pk=unscoped.pk).update(tenant=scoped.tenant, vault=scoped.vault)

    @pytest.mark.parametrize("scope_from", [None, "nothing", "created_at"])
    def test_a_scoped_model_must_name_its_parents_foreign_key(self, scope_from):
        with isolate_apps("identity"), pytest.raises(ImproperlyConfigured, match="Broken.scope_from"):
            type(
                "Broken",
                (VaultScoped,),
                {"__module__": "identity.models", "scope_from": scope_from, "created_at": models.DateTimeField()},
            )


class TestCompositeForeignKeys:
    """The database holds the scope and the links between rows for writes that skip save() (migration 0001)."""

    def _foreign_key_columns(self, table):
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT array_agg(a.attname::text)
                FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey)
                WHERE c.conrelid = %s::regclass AND c.contype = 'f'
                GROUP BY c.oid
                """,
                [table],
            )
            return [set(columns) for (columns,) in cursor.fetchall()]

    @pytest.mark.parametrize("model", SCOPED_MODELS, ids=case_id)
    def test_every_scoped_table_has_one(self, model):
        parent_column = model._meta.get_field(model.scope_from).column
        expected = {parent_column, "tenant_id", "vault_id"}
        assert expected in self._foreign_key_columns(model._meta.db_table)

    @pytest.mark.parametrize("factory, vault_path", COPY_CASES, ids=case_id)
    def test_another_tenant_is_refused(self, factory, vault_path):
        row = factory()
        with refused():
            type(row).objects.filter(pk=row.pk).update(tenant=TenantFactory())

    @pytest.mark.parametrize("factory, vault_path", UNDER_AN_APPLICATION, ids=case_id)
    def test_another_vault_of_the_same_tenant_is_refused(self, factory, vault_path):
        row = factory()
        with refused():
            type(row).objects.filter(pk=row.pk).update(vault=VaultFactory(tenant=row.tenant))

    def test_the_submitter_is_a_member_of_the_actions_application(self):
        with refused():
            IdentityActionFactory(submitter=ApplicationMemberFactory())

    def test_a_withdrawal_events_source_action_is_in_its_application(self):
        with refused():
            WithdrawalEventFactory(source_action=IdentityActionFactory())

    def test_a_withdrawal_events_source_command_is_in_its_vault(self):
        application = ApplicationFactory()
        vault_key = f"uk-1-0123456789-{uuid4()}"
        WithdrawalEventFactory(
            application=application,
            source_action=None,
            source_command=VaultCommandFactory(vault=application.vault),
            source="admin",
            vault_key=vault_key,
        )
        with refused():
            WithdrawalEventFactory(
                application=application,
                source_action=None,
                source_command=VaultCommandFactory(),
                source="admin",
                vault_key=vault_key,
            )


class TestApplicationResource:
    def test_linked_resources_are_the_applications(self):
        link = ApplicationResourceFactory()
        assert list(link.application.resources.all()) == [link.resource]

    def test_a_resource_is_linked_once(self):
        link = ApplicationResourceFactory()
        with refused():
            ApplicationResourceFactory(application=link.application, resource=link.resource)

    def test_a_linked_resource_cant_be_deleted(self):
        link = ApplicationResourceFactory()
        with pytest.raises(models.ProtectedError):
            link.resource.delete()


class TestCollision:
    def test_a_collision_with_another_tenants_action_doesnt_block_its_removal(self):
        earlier = IdentityActionFactory()
        rejection = SubmissionRejectionFactory(
            code="ID_COLLISION", flagged=True, related_action=earlier, related_action_full_id=earlier.action_id
        )
        assert rejection.tenant != earlier.tenant

        earlier.delete()

        rejection.refresh_from_db()
        assert rejection.related_action is None
        assert rejection.related_action_full_id == earlier.action_id


class TestFlags:
    def _set(self, action, flags):
        IdentityAction.objects.filter(pk=action.pk).update(flags=flags)

    def test_up_to_max_flags_codes(self):
        action = IdentityActionFactory()
        self._set(action, [f"FLAG_{n}" for n in range(MAX_FLAGS)])
        with refused():
            self._set(action, [f"FLAG_{n}" for n in range(MAX_FLAGS + 1)])

    @pytest.mark.parametrize("flags", [["id_collision"], ["ID_COLLISION", None], [""], ["ID COLLISION"], ["1D"]])
    def test_every_flag_is_a_code(self, flags):
        action = IdentityActionFactory()
        with refused():
            self._set(action, flags)

    @pytest.mark.parametrize("shape", [[1, MAX_FLAGS + 1], [2, 2]], ids=["too_many_in_one_row", "within_the_bound"])
    def test_flags_are_a_list_however_they_are_written(self, shape):
        """PostgreSQL takes a multidimensional value in an array column; the bound counts every element and
        refuses more than one dimension."""
        action = IdentityActionFactory()
        with (
            pytest.raises(IntegrityError, match="identity_action_flags_bounded"),
            transaction.atomic(),
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "UPDATE identity_identityaction SET flags = array_fill('FLAG'::varchar(40), %s) WHERE id = %s",
                [shape, action.pk],
            )


class TestOtherConstraints:
    def test_metadata_text_is_capped_at_16_kib(self):
        ActionMetadataFactory(text="x" * METADATA_MAX_LENGTH)
        with refused():
            ActionMetadataFactory(text="x" * (METADATA_MAX_LENGTH + 1))

    @pytest.mark.parametrize("text", ["é" * METADATA_MAX_LENGTH, '{"a":"é"}', '{"a":1}\n', "﻿{}"])
    def test_metadata_text_is_printable_ascii(self, text):
        with refused():
            ActionMetadataFactory(text=text)

    def test_a_command_has_exactly_one_issuer(self):
        with refused():
            VaultCommandFactory(issued_by_client=IdentityClientFactory())
        with refused():
            VaultCommandFactory(issued_by_user=None)
        VaultCommandFactory(issued_by_user=None, issued_by_client=IdentityClientFactory())

    @pytest.mark.parametrize("command", ["Delete_entry", "delete-entry", "_delete", "delete entry"])
    def test_a_command_name_has_its_format(self, command):
        with refused():
            VaultCommandFactory(command=command)

    @pytest.mark.parametrize("command", CLIENT_COMMANDS)
    def test_an_identity_client_may_provision(self, command):
        VaultCommandFactory(command=command, issued_by_user=None, issued_by_client=IdentityClientFactory())

    @pytest.mark.parametrize("command", ["delete_entry", "retire_transport_key"])
    def test_only_an_admin_may_issue_other_commands(self, command):
        VaultCommandFactory(command=command)
        with refused():
            VaultCommandFactory(command=command, issued_by_user=None, issued_by_client=IdentityClientFactory())

    def test_a_withdrawal_event_has_exactly_one_source(self):
        application = ApplicationFactory()
        with refused():
            WithdrawalEventFactory(
                application=application, source_command=VaultCommandFactory(vault=application.vault)
            )
        with refused():
            WithdrawalEventFactory(source_action=None, vault_key=f"uk-1-0123456789-{uuid4()}")

    def test_a_resource_name_and_version_are_registered_once(self):
        resource = ResourceFactory()
        with refused():
            ResourceFactory(name=resource.name, version=resource.version)
