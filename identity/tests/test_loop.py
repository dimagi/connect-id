from unittest import mock
from uuid import uuid4

import identity_protocols_vectors as vectors
import pytest
from django.db import IntegrityError
from identity_protocols.errors import IdError

from identity import loop
from identity.factories import (
    ActionMetadataFactory,
    ApplicationFactory,
    ApplicationMemberFactory,
    IdentityActionFactory,
    sha256_hex,
)
from identity.models import ActionMetadata, ActionType, Application, IdentityAction, IdentitySlug, SlugRole
from identity.refusals import Refusal

pytestmark = pytest.mark.django_db


def uk1(member, uuid=None):
    return f"uk-1-{member.uaid}-{uuid or uuid4()}"


@pytest.fixture
def application():
    return ApplicationFactory()


@pytest.fixture
def worker_a(application):
    return ApplicationMemberFactory(application=application)


@pytest.fixture
def worker_b(application):
    return ApplicationMemberFactory(application=application)


def header(action_type, action_id, vault_key):
    """The parts of a parsed envelope header the loop reads."""
    return {"type": action_type, "action_id": action_id, "vault_key": vault_key}


def submission(member, action_type=ActionType.ENROLL, **fields):
    """A new ledger row for `member`'s submission, unsaved, and its IDs as `check_ids` returns them. `fields` sets the
    row's fields, its action ID and vault key among them."""
    fields.setdefault("action_id", uk1(member))
    fields.setdefault("vault_key", uk1(member))
    fields.setdefault("consent_ref", "consent-1" if action_type == ActionType.ENROLL else None)
    ids = loop.check_ids(member.application, member, header(action_type, fields["action_id"], fields["vault_key"]))
    action = IdentityActionFactory.build(application=member.application, submitter=member, type=action_type, **fields)
    return action, ids


def record(member, action_type=ActionType.ENROLL, **ids_and_fields):
    action, ids = submission(member, action_type, **ids_and_fields)
    with loop.recording(action, ids):
        pass
    return action


def slugs_of(action):
    return set(IdentitySlug.objects.filter(action=action).values_list("role", "full_id"))


class TestSharedVectors:
    """identity-protocols' `ids` vectors, through PersonalID's loop, with each vector's allowed schemes on an
    Application."""

    @pytest.mark.parametrize("vector", vectors.select(kind="pure", group="ids"), ids=lambda vector: vector["id"])
    def test_parse(self, vector):
        inputs, expected = vector["inputs"], vector["expect"]["library"]
        assert inputs["operation"] == "parse_id"
        application = Application(id_schemes=inputs["id_schemes"])

        if expected["ok"]:
            parsed = loop.parse(inputs["id"], application)
            assert (parsed.scheme, parsed.slug, dict(parsed.fields)) == (
                expected["scheme"],
                expected["slug"],
                expected["parsed"],
            )
        else:
            with pytest.raises(IdError) as refused:
                loop.parse(inputs["id"], application)
            assert (refused.value.code, refused.value.step) == (expected["code"], expected["step"])


class TestCheckIds:
    def test_a_members_own_ids_pass(self, worker_a):
        action_id, vault_key = uk1(worker_a), uk1(worker_a)

        ids = loop.check_ids(worker_a.application, worker_a, header("enroll", action_id, vault_key))

        assert (ids.action_id.id, ids.vault_key.id) == (action_id, vault_key)
        assert ids.action_id.slug == action_id[-36:]

    @pytest.mark.parametrize("action_type", ["enroll", "verify", "delete"])
    def test_an_action_id_must_be_the_submitters(self, worker_a, worker_b, action_type):
        with pytest.raises(Refusal) as refused:
            loop.check_ids(worker_b.application, worker_b, header(action_type, uk1(worker_a), uk1(worker_b)))

        assert refused.value.code == "ID_NOT_OWNED"

    def test_a_vault_key_being_created_must_be_the_submitters(self, worker_a, worker_b):
        with pytest.raises(Refusal) as refused:
            loop.check_ids(worker_b.application, worker_b, header("enroll", uk1(worker_b), uk1(worker_a)))

        assert refused.value.code == "ID_NOT_OWNED"

    @pytest.mark.parametrize("action_type", ["verify", "delete"])
    def test_any_members_vault_key_may_be_referenced(self, worker_a, worker_b, action_type):
        loop.check_ids(worker_b.application, worker_b, header(action_type, uk1(worker_b), uk1(worker_a)))

    @pytest.mark.parametrize(
        "action_id, code",
        [("not an id", "ID_MALFORMED"), ("uk-1-x", "ID_MALFORMED"), ("pds-1-abc", "ID_SCHEME_UNKNOWN")],
    )
    def test_a_malformed_or_unknown_id_is_refused(self, worker_a, action_id, code):
        with pytest.raises(Refusal) as refused:
            loop.check_ids(worker_a.application, worker_a, header("verify", action_id, uk1(worker_a)))

        assert refused.value.code == code

    def test_only_the_applications_schemes_are_allowed(self, worker_a):
        worker_a.application.id_schemes = []

        with pytest.raises(Refusal) as refused:
            loop.check_ids(worker_a.application, worker_a, header("verify", uk1(worker_a), uk1(worker_a)))

        assert refused.value.code == "ID_SCHEME_UNKNOWN"

    def test_an_unknown_action_type_never_skips_the_ownership_check(self, worker_a, worker_b):
        with pytest.raises(ValueError):
            loop.check_ids(worker_b.application, worker_b, header("enrol", uk1(worker_b), uk1(worker_a)))


class TestRecording:
    def test_an_enrolment_reserves_its_action_ids_slug_and_its_new_vault_keys(self, worker_a):
        action = record(worker_a)

        assert slugs_of(action) == {(SlugRole.ACTION_ID, action.action_id), (SlugRole.VAULT_KEY, action.vault_key)}
        slug = IdentitySlug.objects.get(action=action, role=SlugRole.ACTION_ID).slug
        assert str(slug) == action.action_id[-36:]

    @pytest.mark.parametrize("action_type", [ActionType.VERIFY, ActionType.DELETE])
    def test_a_verify_or_delete_reserves_only_its_action_ids_slug(self, worker_a, action_type):
        action = record(worker_a, action_type, meta_sha256=None if action_type == ActionType.DELETE else sha256_hex())

        assert slugs_of(action) == {(SlugRole.ACTION_ID, action.action_id)}

    def test_what_the_block_writes_commits_with_the_row(self, worker_a):
        action, ids = submission(worker_a)

        with loop.recording(action, ids):
            ActionMetadataFactory(action=action)

        assert ActionMetadata.objects.get().action == action

    def test_a_failure_in_the_block_writes_nothing(self, worker_a):
        action, ids = submission(worker_a)

        with pytest.raises(RuntimeError), loop.recording(action, ids):
            raise RuntimeError

        assert not IdentityAction.objects.exists()
        assert not IdentitySlug.objects.exists()

    def test_a_database_error_in_the_block_is_never_taken_for_a_collision(self, worker_a):
        """Once the slugs are reserved, an IntegrityError is the block's own, even if another submission has taken
        a slug by the time the transaction is rolled back."""
        other = record(worker_a)
        action, ids = submission(worker_a)

        with mock.patch.object(loop, "_holder", return_value=other) as holder, pytest.raises(IntegrityError):
            with loop.recording(action, ids):
                raise IntegrityError

        holder.assert_not_called()
        other.refresh_from_db()
        assert other.flags == []

    def test_a_broken_check_constraint_is_never_taken_for_a_held_id(self, worker_a):
        """A write refused for anything but a unique value propagates, even when another row holds the action ID."""
        earlier = record(worker_a)
        action, ids = submission(
            worker_a, action_id=earlier.action_id, vault_key=earlier.vault_key, envelope_sha256=earlier.envelope_sha256
        )
        action.flags = ["not a code"]

        with pytest.raises(IntegrityError) as refused, loop.recording(action, ids):
            pass

        assert "identity_action_flags_are_codes" in str(refused.value)
        assert IdentityAction.objects.get() == earlier


class TestCollisions:
    def assert_collides_with(self, refused, earlier):
        """Refused as a collision naming the earlier action, which the loop leaves for its caller to flag."""
        assert (refused.value.code, refused.value.earlier) == ("ID_COLLISION", earlier)
        earlier.refresh_from_db()
        assert earlier.flags == []
        assert IdentityAction.objects.get() == earlier

    def test_another_users_action_id_with_the_same_uuid_collides(self, worker_a, worker_b):
        earlier = record(worker_a)
        action, ids = submission(worker_b, action_id=uk1(worker_b, earlier.action_id[-36:]))

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        self.assert_collides_with(refused, earlier)
        assert set(IdentitySlug.objects.values_list("action", flat=True)) == {earlier.pk}

    def test_the_same_action_id_under_another_digest_collides(self, worker_a):
        earlier = record(worker_a)
        action, ids = submission(worker_a, action_id=earlier.action_id)

        assert loop.find_replay(worker_a.user, earlier.action_id, action.envelope_sha256) is None
        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        self.assert_collides_with(refused, earlier)

    def test_a_slug_reused_across_roles_collides(self, worker_a):
        earlier = record(worker_a)
        action, ids = submission(worker_a, ActionType.VERIFY, action_id=earlier.vault_key)

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        self.assert_collides_with(refused, earlier)

    def test_an_enrolments_new_vault_key_may_not_reuse_a_held_slug(self, worker_a):
        earlier = record(worker_a)
        action, ids = submission(worker_a, vault_key=uk1(worker_a, earlier.action_id[-36:]))

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        self.assert_collides_with(refused, earlier)

    def test_slugs_are_unique_across_tenants(self, worker_a):
        elsewhere = ApplicationMemberFactory()
        earlier = record(elsewhere)
        action, ids = submission(worker_a, action_id=uk1(worker_a, earlier.action_id[-36:]))

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        self.assert_collides_with(refused, earlier)
        assert earlier.application.tenant != worker_a.application.tenant

    def test_an_enrolment_sharing_one_slug_between_its_ids_collides_with_itself(self, worker_a):
        uuid = uuid4()
        action, ids = submission(worker_a, action_id=uk1(worker_a, uuid), vault_key=uk1(worker_a, uuid))

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        assert (refused.value.code, refused.value.earlier) == ("ID_COLLISION", None)
        assert not IdentityAction.objects.exists()

    def test_an_action_holding_the_id_without_its_slugs_still_collides(self, worker_a):
        """A ledger row written some other way than `recording`, with no slugs: its action ID is still held."""
        earlier = IdentityActionFactory(application=worker_a.application, submitter=worker_a)
        action, ids = submission(worker_a, action_id=earlier.action_id)

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        self.assert_collides_with(refused, earlier)

    def test_an_earlier_action_is_flagged_once(self, worker_a):
        earlier = record(worker_a, flags=["RESULT_CONFLICT"])

        for _ in range(2):
            flagged = loop.flag_collision(earlier)

        assert flagged.flags == ["RESULT_CONFLICT", "ID_COLLISION"]
        earlier.refresh_from_db()
        assert earlier.flags == ["RESULT_CONFLICT", "ID_COLLISION"]

    def test_a_referenced_vault_keys_slug_is_never_checked(self, worker_a, worker_b):
        """Worker-b verifies uk-1-<b>-U, the UUID of worker-a's vault key under another uaid. PersonalID
        doesn't look referenced vault keys up, so it records the verify and flags nothing; the vault finds no entry
        for that full ID."""
        enrolment = record(worker_a)
        verify = record(worker_b, ActionType.VERIFY, vault_key=uk1(worker_b, enrolment.vault_key[-36:]))

        assert IdentityAction.objects.filter(flags=[]).count() == 2
        assert slugs_of(verify) == {(SlugRole.ACTION_ID, verify.action_id)}


class TestReplays:
    def test_an_identical_upload_recorded_meanwhile_is_a_replay_not_a_collision(self, worker_a):
        """Two identical uploads in flight together: both miss `find_replay`, and the second finds the first's row
        when it writes. It is answered as a replay, and nothing is flagged."""
        earlier = record(worker_a)
        action, ids = submission(
            worker_a, action_id=earlier.action_id, vault_key=earlier.vault_key, envelope_sha256=earlier.envelope_sha256
        )

        with pytest.raises(loop.Replayed) as replayed, loop.recording(action, ids):
            pass

        assert replayed.value.action == earlier
        earlier.refresh_from_db()
        assert earlier.flags == []
        assert IdentityAction.objects.get() == earlier

    def test_another_users_identical_bytes_are_a_collision_not_a_replay(self, worker_a, worker_b):
        """A replay is the same action ID, digest and user. (The ID loop's ownership check refuses another
        member's action ID before this, so the row is built here past it.)"""
        earlier = record(worker_a)
        _, ids = submission(worker_a, action_id=earlier.action_id, vault_key=earlier.vault_key)
        action = IdentityActionFactory.build(
            application=worker_b.application,
            submitter=worker_b,
            action_id=earlier.action_id,
            vault_key=earlier.vault_key,
            envelope_sha256=earlier.envelope_sha256,
        )

        with pytest.raises(Refusal) as refused, loop.recording(action, ids):
            pass

        assert (refused.value.code, refused.value.earlier) == ("ID_COLLISION", earlier)

    def test_the_same_id_user_and_digest_is_a_replay(self, worker_a):
        action = record(worker_a)

        assert loop.find_replay(worker_a.user, action.action_id, action.envelope_sha256) == action

    def test_another_user_with_the_same_id_and_digest_isnt(self, worker_a, worker_b):
        action = record(worker_a)

        assert loop.find_replay(worker_b.user, action.action_id, action.envelope_sha256) is None
