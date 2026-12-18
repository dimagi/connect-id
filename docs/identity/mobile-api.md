# The mobile identity API

The endpoints phones use for Identity Services: `GET identity/applications/` (`identity/config.py`) and
`POST identity/actions/` (`identity/submissions.py`). Both answer 404 while the `identity_services` switch is off.

## Sign-in

PersonalID's Basic password only (`users.auth.DeviceBasicAuthentication`), not connect-id's default authenticators,
so an OAuth bearer token is refused and nothing reads a request's body before the view does. An inactive account
fails Basic itself; a locked one is refused by `identity.permissions.UsableAccount`, with `LOCKED_ACCOUNT`, since
locking the account is how a stolen phone is cut off. Both are 401.

Each endpoint keeps the default throttles and adds its own scope (`identity/throttles.py`):

| Scope | Endpoint | Rate |
|---|---|---|
| `identity_config` | `GET identity/applications/` | 120/hour |
| `identity_actions` | `POST identity/actions/` | 1200/hour |

## The Application config

`GET identity/applications/` returns `{"applications": [...]}`: a config for each Application whose status isn't
`provisioning` and where the caller's membership is active, or was revoked less than 14 days ago. Each has
`config_ver`, `application_id`, `environment`, `status` (`removed` once its vault is), `vault`, `member` (`uaid`,
`role`, and `state`: `active`, or `revoked` within those 14 days), `id_schemes`, `modalities`, `encryption`,
`capture_app` and `resources`.

`encryption` is the vault's unretired transport key, under the envelope's `alg`, `RSA-OAEP-256+A256GCM`, with its
`signature` as the vault published it. It is null while a retired key awaits its replacement, so callouts are
unavailable. `capture_app` is `IDENTITY_CAPTURE_APP`; until it is set, the config lists no Applications, so no
phone starts a capture. The config says nothing about any action.

## Submitting an action

`POST identity/actions/` takes one JSON object: `envelope`, the sealed JWE, and for an enrol or verify `metadata`,
the metadata document's exact bytes as base64url. Its checks run in this order, and the first that fails answers
`{"error_code": <code>}` with the code's status from identity-protocols' codes table (`identity/refusals.py`):

| Check | Refused with |
|---|---|
| The declared `Content-Length`, at most 2 MiB, before the body is read. One that isn't a whole number of bytes is refused too | `REQUEST_TOO_LARGE` (413); `ENVELOPE_MALFORMED` (400) |
| The body: a JSON object with an `envelope` string and an optional `metadata` string, nothing else | `ENVELOPE_MALFORMED` (400) |
| The envelope: at most 192 KiB; the compact form; the header's parameters, `ver`, `type` and `attachments` (`identity_protocols.envelope.parse_header`) | `ENVELOPE_TOO_LARGE` (413); `ENVELOPE_MALFORMED`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_TYPE`, `ATTACHMENTS_NOT_SUPPORTED` (400) |
| A replay: the same action ID, user and envelope digest as a ledger row | Not refused: answered as of its first receipt |
| The membership: the Application on or draining, its vault active, and the caller a member or revoked within the grace | `APPLICATION_UNAVAILABLE` (403) |
| The IDs (`identity/loop.py`): syntax, a scheme the Application allows, the scheme's parse, and ownership | `ID_MALFORMED`, `ID_SCHEME_UNKNOWN` (400); `ID_NOT_OWNED` (403, flagged) |
| The context: its values, a `created_at` that is a real date, and a `consent_ref` on an enrol only | `CONTEXT_INVALID`, `CONSENT_REF_INVALID` (400) |
| The transport key: `kid` is a key of this Application's vault, not retired before receipt | `KEY_UNKNOWN` (409) |
| The metadata: present on an enrol or verify only, canonical base64url, at most 16 KiB, matching `meta_sha256`, then its schema | `META_MISSING`, `META_INVALID` (400); `META_TOO_LARGE` (413); `META_MISMATCH` (400, flagged) |
| The inbox message: one the vault would take | `ENVELOPE_MALFORMED` (400) |
| The record: the ledger row as `received`, its slugs and its metadata, in one transaction | `ID_COLLISION` (409, flagged) |
| The send: the envelope to the vault's inbox, then the row `enqueued` | `VAULT_UNAVAILABLE` (503, with `Retry-After: 60`) |

An accepted action is 202 `{"action_id", "received_at"}`. A replay of a row already `enqueued` or later is 200
`{"action_id", "code": "DUPLICATE", "received_at"}`, with its first `received_at`; a replay of a row still
`received` is sent again and answered as new. No answer says anything about processing.

## IDs, replays and collisions

An action ID, and the vault key an enrolment creates, must embed the submitter's `uaid`; a vault key a verify or
delete names may be any member's. Each ID an action creates reserves its slug in `IdentitySlug`, unique across
roles, schemes, users and tenants:
- a slug already held by another full ID, or by the same ID under another envelope digest, is `ID_COLLISION`. The
  later submission is refused and the earlier action is flagged `ID_COLLISION`, in the same transaction, since
  PersonalID can't tell which of the two took the other's slug;
- an identical upload recorded while this one was in flight is a replay, not a collision;
- a vault key a verify or delete names reserves nothing and isn't looked up: the vault looks it up by its full ID.

## The 14-day grace

A revoked member may still use an Application while the submission's receipt time is less than 14 days after
`revoked_at` (`identity/members.py`). Their config shows them `revoked`, so no new capture starts, and actions they
captured before still arrive.

## What is stored, and what never is

- The ledger row (`IdentityAction`): the IDs and the header's fields, the envelope's SHA-256 and size, and the
  times. The metadata document's exact text (`ActionMetadata`), checked before it is written.
- A refusal (`SubmissionRejection`): the code, the IDs claimed if they have an ID's syntax, and the envelope's
  digest. No payload.
- **The envelope is never stored.** It exists only in the request and in the inbox message.
  `identity/tests/test_schema.py` fails if an identity column could hold one. Sentry gets no request body or frame
  variables from a request under `/identity/` (`identity/sentry.py`).

## What gets logged

| Line | Level | When |
|---|---|---|
| `identity config: applications=<n>` | INFO | Each config sync. Nothing else |
| `identity submission: outcome=<code, accepted or resent> action_id=… type=… application_id=… envelope_sha256=… size=…` | INFO | Each submission. Never the envelope, metadata or a key |
| `identity_submission_flagged` | WARNING, `connectid.security` | A flagged refusal: `user_id`, `reason` (the code), `application_id` and the claimed `action_id` |

A refused sign-in gets the usual security event; see [security-logging.md](../security-logging.md).

## Flagged refusals

`ID_NOT_OWNED`, `META_MISMATCH` and `ID_COLLISION` are flagged: the `SubmissionRejection` is kept as flagged, and a
flag notice goes to the vault through its inbox (see [vault-channel.md](vault-channel.md)), written in the same
transaction as the rejection and, for a collision, the earlier action's flag. A notice the vault would refuse is
logged and reported to Sentry, and the rejection kept, flagged.
