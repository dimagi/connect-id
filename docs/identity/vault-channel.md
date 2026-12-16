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

A command's or flag notice's message is checked when it is written, so one the vault would refuse is never stored.
The vault processes each message once, by its ID, so sending one twice is harmless.

- `resend_unsent_vault_messages` (Celery beat, every minute) sends the commands and flag notices still unsent a
  minute after they were queued, oldest first, 100 at a time, for at most 30 seconds. It stops at the first SQS
  failure.
- A command's issuer is a PersonalID user's or identity client's primary key, never a username.

## What gets logged

| Line | Level | When |
|---|---|---|
| `identity vault send failed: <ids> <error>; it stays unsent` | WARNING; ERROR, which reaches Sentry, for a missing grant or queue | SQS didn't take a message |
| `identity: <task> not queued for <pk>; the re-send task will send it` | WARNING | The Celery broker was down when the transaction committed |

SQS errors are logged by their class and code only, since their text names the vault's account.
