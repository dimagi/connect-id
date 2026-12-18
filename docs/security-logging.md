# Security logging

Who tried to get in, what was refused and what changed on an account is logged as **security events**, one line
each, by the `connectid.security` logger (`utils/security_log.py`). They go to stdout with the rest of the logs,
so in production they are in the CloudWatch log group of the container that handled the request.

```
WARNING 2026-12-03 10:02:11,431 connectid.security security_event event=login_failed username=3f9c1a7be02d44a1b6c0 route=/users/heartbeat ip=203.0.113.7 request_id=5d0c1e9a4b7f3a21
WARNING 2026-12-03 10:02:40,117 connectid.security security_event event=backup_code_failed user_id=812 reason=incorrect attempts_left=0 route=/users/recover/confirm_backup_code ip=203.0.113.7 request_id=9a41c07be3d25f68
WARNING 2026-12-03 10:02:40,119 connectid.security security_event event=account_locked user_id=812 route=/users/recover/confirm_backup_code ip=203.0.113.7 request_id=9a41c07be3d25f68
```

The same fields are on the log record as `security_event`.

## Fields

| Field | Meaning |
|---|---|
| `event` | What happened. See the table below |
| `user_id` | The account the event is about, when it is known |
| `actor_id` | The signed-in caller, when there is one and it is not `user_id` (an admin unlocking an account), or the admin running an identity management command |
| `username` | The username a failed login gave. It is what the caller sent, so it may match no account |
| `reason` | Why it was refused: one of our error codes (`INVALID_TOKEN`, `LOCKED_ACCOUNT`…), or DRF's (`not_authenticated`, `permission_denied`…); for identity events, the admin's reason code, why a message wasn't applied, or the code a submission was refused with |
| `route` | The URL pattern, as on the request line. Never the path |
| `ip` | The client's address |
| `request_id` | The ID on the request's `connectid.requests` line. Events from one request share it |

`route`, `ip` and `request_id` are only there for events logged while handling a request, so not for a
management command or a Celery task.

`ip` is read the way the throttles read it: `NUM_PROXIES` entries from the right of X-Forwarded-For, so entries
the client sent itself are ignored. It is only right while `NUM_PROXIES` matches the number of proxies in front
of the app. Anything there that is not an IP address is logged as `?`.

## Events

Refusals and failures are WARNING. Things that succeeded are INFO.

| Event | Level | When |
|---|---|---|
| `login_failed` | WARNING | A username and password were refused: Basic auth on an API call, the OAuth password grant, or the admin login |
| `login_from_different_device` | WARNING | The password belongs to a device that is no longer the account's latest. Follows a `login_failed` |
| `login_succeeded` | INFO | An admin signed in. API calls authenticate on every request, so they do not log this |
| `auth_failed` | WARNING | A DRF view refused the caller's credentials or found none, and nothing more specific was logged: a bad or expired session token, a bad OAuth token, bad server credentials |
| `permission_denied` | WARNING | A DRF view refused an authenticated caller |
| `throttled` | WARNING | A DRF throttle refused the request (429) |
| `request_denied` | WARNING | Any other 401 or 403 response, with its `status`: the view returned it itself, or it is not a DRF view |
| `health_check_denied` | WARNING | `/status/` was asked for with a missing or wrong token. The response is a 404 |
| `otp_failed` | WARNING | A wrong OTP (`reason=incorrect`), or any OTP once the attempts are used up (`reason=exhausted`). Has `device` (the model) and `attempts_left` |
| `backup_code_failed` | WARNING | A wrong backup code (`reason=incorrect`, with `attempts_left`), or any code for an account that is already locked (`reason=account_locked`). The response to a wrong code is a 200 |
| `account_locked` | WARNING | The last wrong backup code locked the account |
| `account_unlocked` | INFO | An admin, or the `unlock_and_generate_backup_code` command, unlocked an account and issued a new backup code |
| `account_recovered` | INFO | Recovery finished: the account has a new password, and a new device if the phone changed |
| `recovery_pin_changed` | INFO | The user set a new backup code |
| `password_changed` | INFO | The user changed their password |
| `identity_admin_action` | INFO | A PersonalID admin changed identity data or ran an identity admin function, in admin or with an identity management command. Logged once the change commits, so one that rolled back isn't. Has `action`, `actor_id` and the IDs it touched (`application_id`, `vault_id`, `command_id`, `kid`, `uaid`…), and a `reason` code where the action takes one. A free-text note is kept in PersonalID (on the vault command, or in the admin history) and never logged |
| `identity_outbox_unapplied` | WARNING | A message from the identity vault's outbox, or its dead-letter queue, was not applied and stays on the queue. Has `reason` (a code, or the error's class) and the message's IDs: `message_id` and, once the message passes its checks, whichever of `type`, `action_id`, `command_id`, `vault_id` and `kid` it has. Never its contents |
| `identity_submission_flagged` | WARNING | A phone's identity submission was refused with a flagged code, and a flag notice goes to the vault (`POST identity/actions/`). Has `user_id`, `reason` (`ID_NOT_OWNED`, `META_MISMATCH` or `ID_COLLISION`), `application_id` and the `action_id` it claimed, when it passes the ID loop's first step. Never the envelope or metadata |

Every 401 and 403 response has at least one event. A request that is refused with another status has one only
if it is in the table (a wrong backup code, a bad health check token, a failed OAuth password grant).

## The request line

`utils.middleware.RequestLoggingMiddleware` logs every request, refused or not, to `connectid.requests` with the
same `ip` and `request_id`:

```
INFO 2026-12-03 10:02:11,433 connectid.requests request method=POST route=/users/heartbeat query= status=401 duration_ms=41 user_id=None ip=203.0.113.7 request_id=5d0c1e9a4b7f3a21
```

So for any security event, searching the logs for its `request_id` gives the request it came from, and searching
for its `ip` gives everything else that client did.

## What is never logged

Passwords, OTPs, backup codes, tokens, full phone numbers and email addresses. Accounts are named by `user_id`.

A text field is only logged as given if it is a plain token (letters, digits and `_.:@+-`, up to 64 characters).
Anything else is logged as `?`, so a caller cannot forge a log line by putting a newline in a username.

The client IP is personal data. How long it is kept is the retention of the CloudWatch log groups.

## Adding an event

Add a name to `utils/security_log.py` and call `log_security_event` where it happens:

```python
log_security_event(ACCOUNT_LOCKED, user_id=user.pk)
log_security_event(PASSWORD_CHANGED, logging.INFO, user_id=user.pk)
```

It finds the request by itself (`utils/request_context.py`), so there is no request to pass in. Add a row to
the table above.
