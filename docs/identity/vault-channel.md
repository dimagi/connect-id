# The identity vault channel

PersonalID and the identity vault talk only through SQS queues in the vault's account: PersonalID sends to the
vault's inbox, drains its outbox, and drains the outbox's dead-letter queue when an admin asks. The client is
`identity/sqs.py`.

| Setting | What it is |
|---|---|
| `IDENTITY_VAULT_INBOX_URL` | The queue PersonalID sends to. Unset, nothing is sent |
| `IDENTITY_VAULT_OUTBOX_URL` | The queue PersonalID drains. Unset, the drain does nothing |
| `IDENTITY_VAULT_OUTBOX_DLQ_URL` | The outbox's dead-letter queue |
| `IDENTITY_VAULT_REGION`, `IDENTITY_VAULT_ENVIRONMENT` | Where the vault is |
| `IDENTITY_SQS_ENDPOINT_URL` | DEBUG only: a local SQS, such as a moto server |

Every message is checked against identity-protocols' message schemas (`identity_protocols.messages`) before it is
sent or applied. Messages carry IDs, digests and codes, never a username, a phone number or metadata.

## Sending

`identity/inbox.py`.

| Message | Written first as | Sent |
|---|---|---|
| A command | a pending `VaultCommand` | by a Celery task once the transaction commits; `sent` once SQS has taken it |
| A flag notice | a flagged `SubmissionRejection`, with its `flag_id` | the same way; `flag_sent_at` is set once SQS has taken it |
| An accepted action | nothing: the envelope is never stored | within the phone's request (`identity/submissions.py`); the ledger row becomes `enqueued` |

A command's or flag notice's message is checked when it is written, so one the vault would refuse is never stored.
The vault processes each message once, by its ID, so sending one twice is harmless.

- `resend_unsent_vault_messages` (Celery beat, every minute) sends the commands and flag notices still unsent a
  minute after they were queued, oldest first, 100 at a time, for at most 30 seconds. It stops at the first SQS
  failure.
- A command's issuer is a PersonalID user's or identity client's primary key, never a username.
- An action that isn't sent is answered `VAULT_UNAVAILABLE`, and its ledger row stays `received` until the
  phone replays it.

## The outbox

`identity/outbox.py`. `drain_vault_outbox` (Celery beat, every 30 seconds) receives up to 10 messages at a time
for at most 20 seconds, under a lock, so runs never overlap. Each message is applied in its own transaction and
deleted once that commits. Applying is idempotent by the message's ID, so one delivered twice changes nothing.

| Message | What PersonalID does |
|---|---|
| `action_result` | Stores the vault's result (`ActionResult`) and moves the ledger row to `processed` or `rejected`. A different second result keeps the first and flags the row `RESULT_CONFLICT` |
| `command_result` | Moves the command to `acknowledged` or `failed`. An admin delete's `ok` withdraws its vault key |
| `transport_key_published` | Stores the key. A vault's first key activates it and turns on its `provisioning` Applications |
| `entry_reinstated` | Records an operator's undo of a delete, and sets the vault key's withdrawal from all its events |
| `vault_removed` | Marks the vault removed. Its rows are kept |

A message that isn't applied stays on the queue: one that fails its checks, names something PersonalID doesn't
know, conflicts with what PersonalID holds, or whose apply raised. After 5 receives SQS moves it to the dead-letter
queue, whose depth alarms, so nothing is dropped silently. On an SQS error or a lost database connection, the run
ends and leaves its messages for the next run.

Withdrawals follow the vault's clock, not arrival order. Every withdrawn and reinstated event is recorded, and a vault
key's state comes from all of them: the newest decides, and a withdrawal wins a tie. A withdrawn key's `withdrawn_at`
is its first withdrawal at or after its latest reinstatement.

## Admin functions

In Django admin, for superusers. Each calls `identity/services.py`, which checks the change, refuses it with
`IdentityChangeRefused` and a code, or logs it as `identity_admin_action` with a reason code once it commits. Admin
also writes the change to its history. A free-text note stays in PersonalID and is never logged. A function that
asks for confirmation, used with the changelist's "select all", is bound to the rows its confirmation showed: if they
have changed by Confirm, such as an enrolment that has started matching the search, nothing is done and the
confirmation is shown again.

| Where | Function | What it does |
|---|---|---|
| Vaults | Ask again for the keys of vaults still waiting for them | Queues `create_vault` again. Safe to repeat |
| Applications | Set the status: on, draining or off | `draining` still takes uploads |
| Applications | Edit the capture values | Checked against the config schema's modality |
| Applications | Delete a vault entry by its vault key | Queues `delete_entry`. The vault's delete rate limit doesn't count it, and an operator can undo it within 72 hours |
| Application members | Revoke | Uploads are still accepted for 14 days |
| Application members | Reinstate, keeping the uaid | With a reason code, as revoking takes |
| Ledger | Delete the vault entries these enrolments made | For a withdrawn consent: one `delete_entry` per distinct vault key |
| Ledger | Drain the outbox dead-letter queue | Once the cause of its messages is fixed. The drain logs what it applied and left |

## Management commands

Each takes `--admin <username>`, an active PersonalID superuser, who issues its commands to the vault and is named
in the admin history and the security log.

| Command | What it does |
|---|---|
| `create_identity_application --tenant-ref … --tenant-name … --external-ref … --name … [--vault …]` | Provisions a tenant and an Application, made once per external ref. A new vault gets `create_vault`; an existing one of the tenant's gets `register_application` |
| `rotate_transport_key <kid> --reason … [--note …]` | Retires a transport key after a compromise and queues `rotate_transport_key`. Until the vault publishes the next key, the Application config shows none, so callouts are unavailable |

## What gets logged

| Line | Level | When |
|---|---|---|
| `identity vault send failed: <ids> <error>; it stays unsent` | WARNING; ERROR, which reaches Sentry, for a missing grant or queue | SQS didn't take a message |
| `identity vault send skipped: action_id=…; the inbox URL is unset` | WARNING | A phone's action found the inbox unset |
| `identity: <task> not queued for <pk>; the re-send task will send it` | WARNING | The Celery broker was down when the transaction committed |
| `identity outbox drain: applied=<n> left=<n>` | INFO | Each drain run |
| `identity_outbox_unapplied` | WARNING, `connectid.security` | A message wasn't applied: its IDs and the reason, never its contents |
| `identity_admin_action` | INFO, `connectid.security` | An admin function's change committed. A change that rolled back isn't logged |

SQS errors are logged by their class and code only, since their text names the vault's account.
See [security-logging.md](../security-logging.md) for the security events' fields.
