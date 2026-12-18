"""PersonalID's run of the ID-scheme loop, which every phone submission goes through. See docs/identity/mobile-api.md.

identity-protocols checks each ID (`identity_protocols.ids.check_id`): its syntax, a scheme the Application allows,
the scheme's own parse, and, for an ID that must be the submitter's, that it embeds the submitter's `uaid`.
PersonalID gives it its own scheme registry, the Application's allowed `id_schemes`, and the submitter's `uaid`,
which it knows from its own authentication. Slug uniqueness needs the ledger, so it is here:
- Each ID an action creates (its own action ID, and an enrolment's new vault key) reserves its slug in
  `IdentitySlug` as the action's ledger row is written. Slugs are unique across roles, schemes, users and tenants.
  A slug already held, by another full ID or by the same ID under another envelope digest, is `ID_COLLISION`: the
  later submission is refused, and the earlier action is flagged `ID_COLLISION` and carries on. Both are flagged,
  since PersonalID can't tell which of the two took the other's slug. The loop reports the collision and
  writes nothing; the caller flags the earlier action (`flag_collision`) with the rest of its refusal.
- A vault key being referenced, on a verify or a delete, reserves nothing and isn't looked up here. The vault
  looks it up by its full ID, so a slug that matches under another full ID is never PersonalID's to flag.
- A replay, the same full action ID from the same user with the same envelope digest, isn't a collision.
  `find_replay` finds its ledger row before the write; an identical upload recorded meanwhile, while this one was
  in flight, is `Replayed` rather than a collision.

Nothing else in connect-id parses an action ID or a vault key. `parse` checks an ID's syntax and scheme, for the IDs
an admin enters, and `passes_syntax` its syntax alone, for the IDs a refused submission claims.
"""

from contextlib import contextmanager
from typing import NamedTuple

from django.db import IntegrityError, transaction
from identity_protocols.errors import IdError
from identity_protocols.ids import (
    ParsedId,
    Role,
    SubmissionContext,
    check_id,
    default_registry,
    parse_id,
    passes_step1,
)
from psycopg2 import errorcodes

from identity.models import ActionType, IdentityAction, IdentitySlug, SlugRole
from identity.refusals import Refusal, SubmissionCode

# The schemes PersonalID knows: identity-protocols' built-in uk-1. A new scheme is registered here, and each
# Application still allows only those in its `id_schemes`.
REGISTRY = default_registry()


class Replayed(Exception):
    """An identical upload (the same action ID, user and envelope digest) was recorded while this one was in flight.
    `action` is its ledger row, which the submission is answered from, as a replay found before the write is."""

    def __init__(self, action):
        super().__init__(action.action_id)
        self.action = action


class SubmissionIds(NamedTuple):
    """A submission's action ID and vault key, each as `identity_protocols.ids.check_id` parsed it."""

    action_id: ParsedId
    vault_key: ParsedId


def passes_syntax(id_) -> bool:
    """Whether `id_`, of any type, is a string of an ID's syntax, whatever its scheme or owner."""
    return passes_step1(id_)


def parse(id_, application) -> ParsedId:
    """Check an ID of `application`: its syntax, a scheme the Application allows, and that scheme's parse. Raises
    identity-protocols' `IdError`, with the step that refused."""
    return parse_id(id_, application.id_schemes, REGISTRY)


def check_ids(application, member, header) -> SubmissionIds:
    """Check the IDs of a submission by `member`, an `ApplicationMember` of `application`, on its parsed envelope
    header's `action_id`, then its `vault_key`, each in its role for the header's `type`. The action ID,
    and a vault key being created, must embed the member's `uaid`; a vault key being referenced may be any member's.

    Raises `Refusal`: ID_MALFORMED, ID_SCHEME_UNKNOWN or ID_NOT_OWNED. Raises `ValueError` for an action type that
    isn't one of the three, so no misspelling can skip the ownership check."""
    vault_key_role = Role.for_vault_key(header["type"])
    context = SubmissionContext(submitter_uaid=member.uaid)
    try:
        return SubmissionIds(
            check_id(header["action_id"], Role.ACTION_ID, context, application.id_schemes, REGISTRY),
            check_id(header["vault_key"], vault_key_role, context, application.id_schemes, REGISTRY),
        )
    except IdError as error:
        raise Refusal(error.code) from None


def find_replay(user, action_id, envelope_sha256) -> IdentityAction | None:
    """The ledger row a resubmission replays, if it is one: the same full action ID, from the same user, with the
    same envelope digest. Otherwise None, and the submission goes on through the loop. One with the same
    action ID then ends as a collision when it is recorded."""
    return IdentityAction.objects.filter(
        action_id=action_id, submitter__user=user, envelope_sha256=envelope_sha256
    ).first()


@contextmanager
def recording(action, ids):
    """Write `action`, a new ledger row, and reserve the slugs of the IDs it creates, in one transaction with what
    the caller writes inside the block, such as its metadata. All of it commits, or none.

    An action ID or slug already held rolls the transaction back and raises: `Replayed` if the holder is this same
    upload, recorded meanwhile, else a `Refusal(ID_COLLISION)` naming the earlier action, which this doesn't
    flag. Any other error propagates unchanged, a broken check constraint on the row among them: only a unique
    violation means an ID is held."""
    slugs = _created_slugs(action, ids)
    reserved = False
    try:
        with transaction.atomic():
            _write(action, slugs)
            # From here an IntegrityError is the block's own, even if another submission takes one of these slugs
            # before the rollback, so it is never taken for a collision.
            reserved = True
            yield action
    except IntegrityError as error:
        if reserved or not _is_unique_violation(error):
            raise
        earlier = _holder(action, slugs)
        if earlier is None:
            raise
        raise _held_by(earlier, action) from None


def flag_collision(action):
    """Flag an action ID_COLLISION, once, under its ledger row's lock: the earlier action of a collision, whichever
    member's it is. The caller does this in the same transaction as the rest of its refusal."""
    locked = IdentityAction.objects.select_for_update().get(pk=action.pk)
    if SubmissionCode.ID_COLLISION not in locked.flags:
        locked.flags = [*locked.flags, SubmissionCode.ID_COLLISION]
        locked.save(update_fields=["flags", "updated_at"])
    return locked


def _is_unique_violation(error):
    """Whether PostgreSQL refused the write because another row holds one of its unique values."""
    return getattr(error.__cause__, "pgcode", None) == errorcodes.UNIQUE_VIOLATION


def _created_slugs(action, ids):
    """The slug of each ID the action creates, as an unsaved `IdentitySlug`: its own, and on an enrolment its new
    vault key's. Refused as a collision with itself if an enrolment's two IDs share a slug."""
    slugs = [IdentitySlug(slug=ids.action_id.slug, role=SlugRole.ACTION_ID, full_id=ids.action_id.id)]
    if action.type == ActionType.ENROLL:
        slugs.append(IdentitySlug(slug=ids.vault_key.slug, role=SlugRole.VAULT_KEY, full_id=ids.vault_key.id))
    if len({slug.slug for slug in slugs}) < len(slugs):
        raise Refusal(SubmissionCode.ID_COLLISION)
    return slugs


def _write(action, slugs):
    action.save(force_insert=True)
    for slug in slugs:
        slug.action = action
    IdentitySlug.objects.bulk_create(slugs)


def _holder(action, slugs):
    """The earlier action that holds one of these slugs or, failing that, this action ID; None if there is none."""
    held = IdentitySlug.objects.filter(slug__in=[slug.slug for slug in slugs]).select_related("action").first()
    if held is not None:
        return held.action
    return IdentityAction.objects.filter(action_id=action.action_id).first()


def _held_by(earlier, action):
    """What a held action ID or slug means: the same upload, recorded meanwhile, or a collision."""
    if _upload_of(earlier) == _upload_of(action):
        return Replayed(earlier)
    return Refusal(SubmissionCode.ID_COLLISION, earlier=earlier)


def _upload_of(action):
    """What makes two submissions one upload: the full action ID, the user and the envelope digest."""
    return action.action_id, action.submitter.user_id, action.envelope_sha256
