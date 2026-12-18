"""POST identity/actions/: a phone submits an action. See docs/identity/mobile-api.md.

The body is one JSON object: the envelope, and for an enrol or verify the metadata document's exact bytes as
base64url. `Submission.run` checks it in order, after the view's switch, authentication and throttle, and the first
check that fails answers with its code (`identity.refusals`).

- A refusal writes a `SubmissionRejection`, with no payload. A flagged one is forwarded to the vault as a flag
  notice, and a collision's earlier action flagged, in the same transaction, and it logs
  `identity_submission_flagged`.
- An accepted action's ledger row, slugs and metadata are written in one transaction; then its envelope goes to the
  vault's inbox within the request. The envelope is never stored.
- A replay is answered as of its first receipt.

Run it outside any transaction, so that the ledger row has committed before its envelope is sent. No response says
anything about processing. Each submission logs one line: its outcome, IDs, digest and size.
"""

import logging
from http import HTTPStatus
from typing import NamedTuple

import sentry_sdk
from django.core.exceptions import RequestDataTooBig
from django.db import transaction
from django.db.models import Q
from identity_protocols import encoding
from identity_protocols.envelope import check_context, envelope_sha256, parse_header
from identity_protocols.errors import Code, ProtocolError
from identity_protocols.metadata import check_metadata
from identity_protocols.resources import limits

from identity import inbox, loop, members, services
from identity.models import (
    ActionMetadata,
    ActionState,
    Application,
    ApplicationMember,
    ApplicationStatus,
    IdentityAction,
    SubmissionRejection,
    TransportKey,
    VaultState,
)
from identity.refusals import HTTP_STATUS, Refusal, SubmissionCode
from identity.timestamps import format_timestamp, parse_timestamp
from utils.security_log import IDENTITY_SUBMISSION_FLAGGED, log_security_event

logger = logging.getLogger(__name__)

# The declared Content-Length a request may have, checked before its body is read.
MAX_REQUEST_BYTES = limits()["request_max_bytes"]
RETRY_AFTER_SECONDS = 60
BODY_KEYS = frozenset({"envelope", "metadata"})
# The statuses an Application takes uploads in: draining still does, so queued actions arrive.
UPLOADING = (ApplicationStatus.ON, ApplicationStatus.DRAINING)
# The log line's outcome for an action answered as new: first received, or still received and sent again.
ACCEPTED = "accepted"
RESENT = "resent"


class SubmissionResponse(NamedTuple):
    """What the view answers: its HTTP status, its JSON body and any headers."""

    status: int
    body: dict
    headers: dict


class Metadata(NamedTuple):
    """A checked metadata document: its `ver`, and its exact text."""

    ver: int
    text: str


class Submission:
    """One request by `user`, received at `received_at`, which becomes a new action's first receipt.

    What the checks establish is kept on it, for a refusal's record and the log line: the envelope and its digest
    (the body check), the header and the Application it names (the header check), and `created_at` (the context
    check). Each is None until its check has run.
    """

    def __init__(self, user, received_at):
        self.user = user
        self.received_at = received_at
        self.envelope = None
        self.envelope_sha256 = None
        self.header = None
        self.application = None
        self.created_at = None

    @property
    def action_type(self):
        return self.header["type"] if self.header else None

    @property
    def application_id(self):
        return self.application.application_id if self.application else None

    def run(self, declared_length, read_body):
        """The checks in order, from the declared length to the send. `read_body` reads the request's body, which the
        declared-length check runs before."""
        try:
            _check_declared_length(declared_length)
            body = self._read(read_body)
            self._parse_header()
            replayed = loop.find_replay(self.user, self.header["action_id"], self.envelope_sha256)
            if replayed is not None:
                return self._replay(replayed)
            member = self._usable_member()
            ids = loop.check_ids(self.application, member, self.header)
            self._check_context()
            self._check_transport_key()
            metadata = self._check_metadata(body.get("metadata"))
            action = self._record(member, ids, metadata)
        except loop.Replayed as replayed:
            return self._replay(replayed.action)
        except Refusal as refusal:
            return self._refuse(refusal)
        return self._send(action, ACCEPTED)

    def _read(self, read_body):
        """The body: a JSON object with an `envelope` string and an optional `metadata` string, and nothing else."""
        try:
            body = encoding.loads(read_body())
        except RequestDataTooBig:
            raise Refusal(SubmissionCode.REQUEST_TOO_LARGE) from None
        except ValueError:
            raise Refusal(Code.ENVELOPE_MALFORMED) from None
        if not _is_submission_body(body):
            raise Refusal(Code.ENVELOPE_MALFORMED)
        self.envelope = body["envelope"]
        # Only an ASCII string can be an envelope; anything else is refused by the header check, without a digest.
        if self.envelope.isascii():
            self.envelope_sha256 = envelope_sha256(self.envelope)
        return body

    def _parse_header(self):
        """The envelope's size cap, compact form and header allow-list (`identity_protocols.envelope.parse_header`).
        The Application it names, if there is one, scopes the submission from here on."""
        try:
            self.header = parse_header(self.envelope).header
        except ProtocolError as error:
            raise Refusal(error.code) from None
        self.application = (
            Application.objects.select_related("vault").filter(application_id=self.header["application_id"]).first()
        )

    def _replay(self, action):
        """A replay, judged as of its first receipt. Enqueued or later, it is DUPLICATE; still received, it is
        sent again with its first `received_at` and answered as new."""
        if action.state == ActionState.RECEIVED:
            return self._send(action, RESENT)
        self._log(SubmissionCode.DUPLICATE)
        body = {
            "action_id": action.action_id,
            "code": SubmissionCode.DUPLICATE,
            "received_at": format_timestamp(action.received_at),
        }
        return SubmissionResponse(HTTP_STATUS[SubmissionCode.DUPLICATE], body, {})

    def _usable_member(self):
        """The membership: the Application is on or draining, its vault active, and the caller may still use it."""
        if not _takes_uploads(self.application):
            raise Refusal(SubmissionCode.APPLICATION_UNAVAILABLE)
        member = ApplicationMember.objects.filter(
            members.usable_filter(self.received_at), application=self.application, user=self.user
        ).first()
        if member is None:
            raise Refusal(SubmissionCode.APPLICATION_UNAVAILABLE)
        return member

    def _check_context(self):
        """The context's values, and a `created_at` that is a real moment, which the schema's pattern alone
        doesn't ensure (it allows 30 February)."""
        try:
            check_context(self.header)
        except ProtocolError as error:
            raise Refusal(error.code) from None
        try:
            self.created_at = parse_timestamp(self.header["context"]["created_at"])
        except ValueError:
            raise Refusal(Code.CONTEXT_INVALID) from None

    def _check_transport_key(self):
        """The transport key: `kid` is a key of this Application's vault, not retired before receipt."""
        unretired = Q(retired_at=None) | Q(retired_at__gt=self.received_at)
        if not TransportKey.objects.filter(unretired, vault=self.application.vault, kid=self.header["kid"]).exists():
            raise Refusal(SubmissionCode.KEY_UNKNOWN)

    def _check_metadata(self, encoded):
        """The metadata document, from canonical base64url, checked against the header and its allow-list
        schema; None for a delete."""
        try:
            data = None if encoded is None else encoding.b64url_decode(encoded)
        except ValueError:
            raise Refusal(Code.META_INVALID) from None
        try:
            document = check_metadata(
                self.action_type,
                data,
                meta_sha256=self.header.get("meta_sha256"),
                model_sha256=self.header.get("model_sha256"),
            )
        except ProtocolError as error:
            raise Refusal(error.code) from None
        # check_metadata accepts only printable ASCII, so the decode can't fail.
        return None if document is None else Metadata(document["ver"], data.decode("ascii"))

    def _record(self, member, ids, metadata):
        """The ledger row as received, its slugs and its metadata, in one transaction, once its inbox message
        is one the vault takes (as a command's or flag notice's is checked before it is stored). A held slug is the
        loop's ID_COLLISION, or `Replayed` if the same upload was recorded meanwhile."""
        action = self._ledger_row(member)
        try:
            inbox.check(inbox.action_message(action, self.envelope))
        except ProtocolError:
            raise Refusal(Code.ENVELOPE_MALFORMED) from None
        with loop.recording(action, ids):
            if metadata is not None:
                ActionMetadata.objects.create(action=action, ver=metadata.ver, text=metadata.text)
        return action

    def _ledger_row(self, member):
        header, context = self.header, self.header["context"]
        return IdentityAction(
            application=self.application,
            submitter=member,
            type=header["type"],
            action_id=header["action_id"],
            vault_key=header["vault_key"],
            kid=header["kid"],
            model_sha256=header.get("model_sha256"),
            meta_sha256=header.get("meta_sha256"),
            envelope_sha256=self.envelope_sha256,
            envelope_size=len(self.envelope),
            form_instance_id=context["form_instance_id"],
            case_id=context["case_id"],
            consent_ref=context.get("consent_ref"),
            device_created_at=self.created_at,
            received_at=self.received_at,
            state=ActionState.RECEIVED,
        )

    def _send(self, action, outcome):
        """The send: the envelope to the vault's inbox, then the row enqueued. If it isn't sent, VAULT_UNAVAILABLE,
        and the row stays received for the phone's replay."""
        try:
            inbox.send_action(action, self.envelope)
        except inbox.InboxUnavailable:
            code = SubmissionCode.VAULT_UNAVAILABLE
            self._log(code)
            return SubmissionResponse(
                HTTP_STATUS[code], {"error_code": code}, {"Retry-After": str(RETRY_AFTER_SECONDS)}
            )
        self._log(outcome)
        body = {"action_id": action.action_id, "received_at": format_timestamp(action.received_at)}
        return SubmissionResponse(HTTPStatus.ACCEPTED, body, {})

    def _refuse(self, refusal):
        """A refusal: a SubmissionRejection, with no payload. A flagged one's notice to the vault, and a
        collision's flag on the earlier action, are written in the same transaction, so the notice is sent once it
        commits."""
        with transaction.atomic():
            earlier = loop.flag_collision(refusal.earlier) if refusal.earlier is not None else None
            rejection = SubmissionRejection.objects.create(
                user=self.user,
                application=self.application,
                claimed_action_id=self._claimed("action_id"),
                claimed_vault_key=self._claimed("vault_key"),
                type=self.action_type,
                code=refusal.code,
                flagged=refusal.flagged,
                related_action=earlier,
                related_action_full_id=earlier.action_id if earlier else None,
                envelope_sha256=self.envelope_sha256,
                received_at=self.received_at,
            )
            if rejection.flagged:
                _queue_flag_notice(rejection)
        if rejection.flagged:
            log_security_event(
                IDENTITY_SUBMISSION_FLAGGED,
                logging.WARNING,
                user_id=self.user.pk,
                reason=rejection.code,
                application_id=self.application_id,
                action_id=rejection.claimed_action_id,
            )
        self._log(refusal.code)
        return SubmissionResponse(refusal.http_status, {"error_code": refusal.code}, {})

    def _claimed(self, name):
        """An ID the header claims, kept only if it has an ID's syntax (`loop.passes_syntax`)."""
        value = self.header.get(name) if self.header else None
        return value if loop.passes_syntax(value) else None

    def _log(self, outcome):
        """The one log line per submission, with its outcome: a code, ACCEPTED or RESENT. Only checked values:
        never the envelope, metadata or a key."""
        logger.info(
            "identity submission: outcome=%s action_id=%s type=%s application_id=%s envelope_sha256=%s size=%s",
            outcome,
            self._claimed("action_id"),
            self.action_type,
            self.application_id,
            self.envelope_sha256,
            len(self.envelope) if self.envelope is not None else None,
        )


def _queue_flag_notice(rejection):
    try:
        services.queue_flag_notice(rejection)
    except services.IdentityChangeRefused as error:
        # The vault would refuse the notice; the rejection is kept, flagged, for admin and later reconciliation.
        logger.error("identity flag notice not queued: rejection=%s code=%s", rejection.pk, error.code)
        sentry_sdk.capture_exception(error)


def _is_submission_body(body):
    if not isinstance(body, dict) or set(body) - BODY_KEYS:
        return False
    return isinstance(body.get("envelope"), str) and isinstance(body.get("metadata", ""), str)


def _takes_uploads(application):
    if application is None:
        return False
    return application.status in UPLOADING and application.vault.state == VaultState.ACTIVE


def _check_declared_length(declared_length):
    """The declared Content-Length, before the body is read. A missing one counts as 0. One that isn't a whole
    number of bytes is refused outright, rather than left to how the server would read it."""
    try:
        declared = int(declared_length or 0)
    except ValueError:
        raise Refusal(Code.ENVELOPE_MALFORMED) from None
    if declared < 0:
        raise Refusal(Code.ENVELOPE_MALFORMED)
    if declared > MAX_REQUEST_BYTES:
        raise Refusal(SubmissionCode.REQUEST_TOO_LARGE)
