import pytest
from django.apps import apps
from django.contrib import admin
from django.urls import reverse

from identity.factories import (
    ActionMetadataFactory,
    ActionResultFactory,
    ApplicationResourceFactory,
    IdentityActionFactory,
    IdentityClientFactory,
    IdentitySlugFactory,
    SubmissionRejectionFactory,
    TransportKeyFactory,
    VaultCommandFactory,
    WithdrawalEventFactory,
)
from identity.models import ActionType, IdentityAction, IdentityClient, SlugRole, WithdrawalEvent
from users.factories import UserFactory

pytestmark = pytest.mark.django_db

MODEL_BACKEND = "django.contrib.auth.backends.ModelBackend"
MODELS = list(apps.get_app_config("identity").get_models())


def model_name(model):
    return model.__name__


def admin_url(model, view, *args):
    return reverse(f"admin:identity_{model._meta.model_name}_{view}", args=args)


def changelist_rows(su_client, model, **params):
    response = su_client.get(admin_url(model, "changelist"), params)
    assert response.status_code == 200
    return {row.pk: row for row in response.context["cl"].result_list}


@pytest.fixture
def su_client(client):
    client.force_login(UserFactory(is_staff=True, is_superuser=True), backend=MODEL_BACKEND)
    return client


@pytest.fixture
def one_of_each():
    """A row of every identity model."""
    action = IdentityActionFactory()
    application = action.application
    link = ApplicationResourceFactory(application=application)
    rows = [
        IdentityClientFactory(),
        TransportKeyFactory(vault=application.vault),
        IdentitySlugFactory(action=action),
        ActionMetadataFactory(action=action),
        ActionResultFactory(action=action),
        SubmissionRejectionFactory(application=application, related_action=action),
        VaultCommandFactory(vault=application.vault),
        WithdrawalEventFactory(application=application, source_action=action, vault_key=action.vault_key),
    ]
    rows += [application, application.tenant, application.vault, action, action.submitter, link, link.resource]
    return {type(row): row for row in rows}


class TestProductionCheck:
    """The check after the identity tables first deploy: the admin lists render, empty."""

    @pytest.mark.parametrize("model", MODELS, ids=model_name)
    def test_every_list_renders_empty(self, su_client, model):
        response = su_client.get(admin_url(model, "changelist"))

        assert response.status_code == 200
        assert response.context["cl"].result_count == 0

    def test_the_index_lists_every_model(self, su_client):
        response = su_client.get(reverse("admin:app_list", args=["identity"]))

        assert response.status_code == 200
        assert {m["object_name"] for m in response.context["app_list"][0]["models"]} == set(map(model_name, MODELS))


class TestReadOnly:
    def test_one_of_each_covers_every_model(self, one_of_each):
        assert set(one_of_each) == set(MODELS)

    @pytest.mark.parametrize("model", MODELS, ids=model_name)
    def test_every_list_renders_its_rows(self, su_client, one_of_each, model):
        response = su_client.get(admin_url(model, "changelist"))

        assert response.status_code == 200
        assert response.context["cl"].result_count == 1

    @pytest.mark.parametrize("model", MODELS, ids=model_name)
    def test_detail_pages_show_but_change_nothing(self, su_client, one_of_each, model):
        url = admin_url(model, "change", one_of_each[model].pk)

        response = su_client.get(url)
        assert response.status_code == 200
        assert 'name="_save"' not in response.content.decode()
        assert su_client.post(url, {}).status_code == 403

    @pytest.mark.parametrize("model", MODELS, ids=model_name)
    def test_nothing_is_added_or_deleted(self, su_client, one_of_each, model):
        assert su_client.get(admin_url(model, "add")).status_code == 403
        assert su_client.get(admin_url(model, "delete", one_of_each[model].pk)).status_code == 403

    def test_no_bulk_delete_action(self, su_client, one_of_each):
        response = su_client.get(admin_url(IdentityAction, "changelist"))

        assert "delete_selected" not in response.content.decode()

    def test_the_client_secret_hash_is_never_shown(self, su_client, one_of_each):
        client = one_of_each[IdentityClient]
        algorithm, salt, digest = client.secret_hash.split("$")
        for url in (admin_url(IdentityClient, "changelist"), admin_url(IdentityClient, "change", client.pk)):
            content = su_client.get(url).content.decode()
            for part in (client.secret_hash, salt, digest, "secret_hash", "Secret hash"):
                assert part not in content


class TestAccess:
    @pytest.mark.parametrize("model", MODELS, ids=model_name)
    def test_staff_without_superuser_are_refused(self, client, model):
        client.force_login(UserFactory(is_staff=True), backend=MODEL_BACKEND)

        assert client.get(admin_url(model, "changelist")).status_code == 403

    def test_staff_without_superuser_dont_see_the_app(self, client):
        client.force_login(UserFactory(is_staff=True), backend=MODEL_BACKEND)

        assert client.get(reverse("admin:app_list", args=["identity"])).status_code == 404


class TestLedgerList:
    ledger_admin = admin.site._registry[IdentityAction]

    @pytest.fixture
    def enrolment(self):
        action = IdentityActionFactory(type=ActionType.ENROLL)
        IdentitySlugFactory(action=action, role=SlugRole.ACTION_ID)
        IdentitySlugFactory(action=action, role=SlugRole.VAULT_KEY)
        return action

    @pytest.fixture
    def verify(self, enrolment):
        action = IdentityActionFactory(
            application=enrolment.application,
            submitter=enrolment.submitter,
            type=ActionType.VERIFY,
            vault_key=enrolment.vault_key,
        )
        IdentitySlugFactory(action=action, role=SlugRole.ACTION_ID)
        return action

    def _rows(self, su_client, **params):
        return changelist_rows(su_client, IdentityAction, **params)

    def _slug(self, action, role):
        return action.slugs.get(role=role).slug

    def test_slug_columns_show_the_reserved_slugs(self, su_client, enrolment, verify):
        rows = self._rows(su_client)
        enrolment_key_slug = self._slug(enrolment, SlugRole.VAULT_KEY)

        assert self.ledger_admin.action_slug(rows[enrolment.pk]) == self._slug(enrolment, SlugRole.ACTION_ID)
        assert self.ledger_admin.vault_key_slug(rows[enrolment.pk]) == enrolment_key_slug
        assert self.ledger_admin.action_slug(rows[verify.pk]) == self._slug(verify, SlugRole.ACTION_ID)
        # The verify references the enrolment's vault key, so it shows the slug the enrolment reserved.
        assert self.ledger_admin.vault_key_slug(rows[verify.pk]) == enrolment_key_slug

    def test_the_slug_column_is_rendered(self, su_client, enrolment):
        response = su_client.get(admin_url(IdentityAction, "changelist"))

        assert str(self._slug(enrolment, SlugRole.VAULT_KEY)) in response.content.decode()

    def test_an_id_without_a_reserved_slug_shows_none(self, su_client):
        action = IdentityActionFactory()

        row = self._rows(su_client)[action.pk]

        assert self.ledger_admin.action_slug(row) is None
        assert self.ledger_admin.vault_key_slug(row) is None

    def test_search_by_slug_finds_the_action_that_reserved_it(self, su_client, enrolment, verify):
        rows = self._rows(su_client, q=str(self._slug(verify, SlugRole.ACTION_ID)).upper())

        assert set(rows) == {verify.pk}

    @pytest.mark.parametrize("field", ["action_id", "vault_key", "consent_ref", "case_id"])
    def test_search_by_full_value(self, su_client, enrolment, verify, field):
        rows = self._rows(su_client, q=getattr(enrolment, field))

        expected = {enrolment.pk, verify.pk} if field == "vault_key" else {enrolment.pk}
        assert set(rows) == expected

    def test_search_for_anything_else_finds_nothing(self, su_client, enrolment):
        assert self._rows(su_client, q="not-a-uuid") == {}

    def test_flagged_filter(self, su_client, enrolment, verify):
        IdentityAction.objects.filter(pk=verify.pk).update(flags=["ID_COLLISION"])

        assert set(self._rows(su_client, flagged="yes")) == {verify.pk}
        assert set(self._rows(su_client, flagged="no")) == {enrolment.pk}

    def test_filter_by_vault(self, su_client, enrolment):
        other = IdentityActionFactory()

        assert set(self._rows(su_client, vault__id__exact=other.vault_id)) == {other.pk}


def test_withdrawal_events_show_the_vault_key_slug(su_client):
    event = WithdrawalEventFactory()
    enrolment = IdentityActionFactory(application=event.application, vault_key=event.vault_key)
    slug = IdentitySlugFactory(action=enrolment, role=SlugRole.VAULT_KEY)

    row = changelist_rows(su_client, WithdrawalEvent)[event.pk]

    assert str(admin.site._registry[WithdrawalEvent].vault_key_slug(row)) == str(slug.slug)
