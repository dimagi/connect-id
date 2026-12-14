# One-Time Code (OTP) Flows

This page lists every place ConnectID sends a one-time code to a user, where the mobile app sends the code back, and what a correct code changes.

There are two ways a phone number gets verified:

- **Firebase Phone Auth**: Google sends and checks the code inside the app. ConnectID only checks the resulting Firebase ID token. This is the default.
- **ConnectID ("PersonalID") SMS**: ConnectID generates the code, stores it on an OTP device row, and sends it through the SMS vendor (Twilio), or by WhatsApp when the app asks for it (see [SMS or WhatsApp](#sms-or-whatsapp)). The app uses this as a fallback.

Email addresses are always verified with a ConnectID code.

## Summary

| Flow | Who calls it | Send endpoint | Device model | Confirm endpoint | A correct code sets |
|------|--------------|---------------|--------------|------------------|---------------------|
| [Firebase](#1-firebase-phone-auth) | Setup session or logged-in user | none (Google sends it) | none | `validate_firebase_id_token` | `session.is_phone_validated` (session only) |
| [Session SMS](#2-session-sms-device-setup) | Setup session | `send_session_otp` | `SessionPhoneDevice` | `confirm_session_otp` | `session.is_phone_validated` |
| [Primary phone](#3-primary-phone-logged-in) | Logged-in user | `validate_phone` | `PhoneDevice` | `confirm_otp` | `user.phone_validated` |
| [Email](#4-email) | Setup session or logged-in user | `send_email_otp` | `SessionEmailOTPDevice` / `UserEmailOTPDevice` | `verify_email_otp` | `session.verified_email` or `user.email` |
| [Support lookup](#support-lookup-from-commcare-connect) | CommCare Connect (server) | nothing is sent | `SessionPhoneDevice` | same as Session SMS | — |

All endpoints are under `/users/` (see `users/urls.py`). Views are in `users/views.py`.

Older endpoints that the app no longer calls have been removed. They are listed at the end, under [Removed endpoints](#removed-endpoints).

## How callers authenticate

- **Setup session**: `start_device_configuration` creates a `ConfigurationSession` and returns its `key` as `token`. The app uses this token for the rest of setup, both when creating a new account and when recovering an existing one. It sends it as `Authorization: Bearer <token>`, checked by `SessionTokenAuthentication` (`users/auth.py`). A session expires after 4 hours. `request.user` is a placeholder `SessionUser`; the session is on `request.auth`.
- **Logged-in user**: at the end of setup the app receives a `username` and `password`. `complete_profile` (new account) generates a random username. `complete_recovery` (existing account) returns the user's existing username. Both generate a new random password. The app sends these as HTTP Basic auth on every later request, checked by `DeviceBasicAuthentication`. These are the DRF defaults in `connectid/settings.py`, so any view without its own `authentication_classes` expects them.

## Shared code behaviour

Every ConnectID code goes through `BaseOTPDevice` in `users/models.py`, which builds on `django_otp`'s `SideChannelDevice`.

**Sending** (`generate_challenge()` → `_attempt_send()`):

1. Locks the device row (`_reserve_send()`).
2. Makes a new code only if there is none or the current one expires within 5 minutes. Otherwise it re-sends the same code.
3. Applies a resend cooldown of 2<sup>attempts</sup> minutes (2, 4, 8, …). If the cooldown has not passed it raises `RateLimitedError`.
4. Records the send (`otp_last_sent`, `attempts`, any new code) and releases the lock, so a slow vendor doesn't hold it.
5. Sends the code. Phone devices call `DeliveryChannel.send_otp()` (`delivery/channels.py`) for the channel the app asked for, SMS by default. It makes the same checks for every channel (test numbers, supported countries, the send limits) and then calls the channel's send: `send_sms()` (`sms/__init__.py`), which picks a vendor from `SMS_VENDORS` (`sms/registry.py`), Twilio in production and console output locally, or `whatsapp.send_otp()` (`whatsapp/__init__.py`). Email devices call `send_email_otp_message()` (`users/email_utils.py`).
6. If the send fails, puts back the fields from before step 2 (`_undo_reservation()`), so the failure starts no cooldown and the user keeps their old code. This is skipped if the row has changed since step 4 (another send, or the code was verified or guessed at), so that change is not lost.

SMS codes are valid for 30 minutes. Email codes are valid for `EMAIL_OTP_VALIDITY_SECONDS` (default 1800).

`PhoneDevice.generate_challenge()` ignores `RateLimitedError` unless called with `suppress_rate_limit=False`. Its only caller, `validate_phone`, passes `False`, so a rate-limited request gets a 429.

**Verifying** (`verify_token()`):

1. Locks the device row so concurrent wrong guesses each count.
2. Fails immediately once `MAX_OTP_VERIFY_ATTEMPTS` (3) wrong guesses have been made.
3. A correct code resets the counters. The wrong guess that uses the last attempt burns the code: it is cleared and expires immediately, so a new code must be requested.
4. Email devices also add an hour-based cooldown after a burn: 1, 2, then at most 4 hours (`MAX_OTP_BURN_COOLDOWN_HOURS`).

## Which method the app uses

`start_device_configuration` tells the app how to send the setup code:

- API v2: `sms_method: "firebase"` and `otp_fallback: true`.
- API v1: `sms_method: "personal_id"` for invited users, otherwise `"firebase"`, with no fallback.

In the Android app (`BasePersonalIdPhoneVerificationFragment.kt` in `dimagi/commcare-android`), the phone verification screen starts with that method. When fallback is allowed it switches to ConnectID SMS after a non-recoverable Firebase error or on the first resend. Signup allows fallback when `otp_fallback` is true; Manage Profile always starts with Firebase and always allows fallback. `ApiPersonalId.sendPhoneOtp()` calls `validate_phone` when it has Basic auth and `send_session_otp` when it has a session token.

## SMS or WhatsApp

`send_session_otp` and `validate_phone` take an optional `channel` in the request body. This is the contract in the mobile tech spec ([CCCT-3032](https://dimagi.atlassian.net/browse/CCCT-3032)):

```json
{"channel": "sms"}
{"channel": "whatsapp"}
```

No body, or a missing, `null` or empty `channel`, means `sms`. The app sends no body while the `whatsapp_otp` toggle is off, so those requests are the same as before this parameter existed. The code, its validity, the resend cooldown and `confirm_session_otp` / `confirm_otp` are the same for both: only the delivery changes. The device keeps one code and one resend cooldown, so switching channel re-sends the same code (unless it is close to expiry) and doesn't get round the cooldown.

On success both endpoints answer 200 with the channel used:

```json
{"channel": "whatsapp"}
```

| Status | Body | When |
|--------|------|------|
| 400 | `{"error_code": "INVALID_DATA"}` | `channel` is not `sms` or `whatsapp`, or the body is not a JSON object or can't be read |
| 422 | `{"error_code": "WHATSAPP_SEND_FAILED"}` | `channel` is `whatsapp` but the `whatsapp_otp` switch is off (or doesn't exist). The app asks for WhatsApp only with the toggle on, so this means the switch was turned off after the app read it |
| 503 | `{"error_code": "WHATSAPP_UNAVAILABLE"}` | WhatsApp itself failed: the `WHATSAPP_*` settings are missing, the WhatsApp limit for the number's country is reached (SMS may still have room), or Meta rejected the message (e.g. the business portfolio is over its messaging limit), could not be reached, or replied unexpectedly. [Meta's error code](https://developers.facebook.com/docs/whatsapp/cloud-api/support/error-codes), when it gave one, is logged, not returned |
| 429 | `{"error_code": "RATE_LIMITED", "retry_after_seconds": 120}` | As for SMS: the resend cooldown, or the per-number or per-user limits both channels share |
| 403 | `{"error_code": "UNSUPPORTED_COUNTRY"}` | As for SMS: `SMS_SUPPORTED_COUNTRY_CODES` applies to WhatsApp too |

ConnectID never switches to SMS by itself. The app handles `WHATSAPP_SEND_FAILED` and `WHATSAPP_UNAVAILABLE` the same way, by offering SMS. Neither sends a code or starts the resend cooldown, so an SMS can be requested straight away. A send Meta rejects, or one the WhatsApp country limit blocks, still counts against the number's limit, which SMS shares (see `docs/rate-limits.md`).

**Switch.** The app learns whether to offer WhatsApp from the `whatsapp_otp` waffle switch, which `start_device_configuration` (in `toggles`, for signup) and `/toggles/` (for Manage Profile) return with the others. It is on or off for everyone. Turning it off also makes the server refuse WhatsApp requests. `/toggles/` lists only switches that exist in the database, so until an admin creates `whatsapp_otp` the key is missing: the app should treat a missing key as off.

**Sending.** `DeliveryChannel.send_otp()` treats both channels the same: it skips numbers starting with `TEST_NUMBER_PREFIX`, raises `SendError` if the channel's settings are missing (`WHATSAPP_CONFIGURED` for WhatsApp; for SMS, any value of the default vendor's `SMS_VENDORS` entry), checks the country and the limits, and raises the same errors for both (`CountryNotSupportedError`, `SendRateLimitedError`, `CountryRateLimitedError`, `SendError`). Only the send differs. `whatsapp.send_otp()` sends the template named by `WHATSAPP_OTP_TEMPLATE_NAME` (`otp_code`), with the code as its one parameter (`{{1}}`), from `WHATSAPP_PHONE_NUMBER_ID`. WhatsApp and SMS share the per-number and per-user limits; each has its own per-country limit (`sms:country:*`, `whatsapp:country:*`). See `docs/rate-limits.md`. Only the endpoints' responses differ by channel: the WhatsApp error codes above are for WhatsApp, and a failed SMS send is still a 500.

## Flows

### 1. Firebase phone auth

Default for device setup and for Manage Profile. ConnectID never sees the code.

```mermaid
sequenceDiagram
    participant App as Mobile app
    participant CID as ConnectID
    participant FB as Firebase (Google)
    App->>CID: POST start_device_configuration {phone_number}
    CID-->>App: token, sms_method: firebase, otp_fallback
    App->>FB: request code (Firebase SDK)
    FB-->>App: SMS with code
    App->>FB: submit code
    FB-->>App: Firebase ID token
    App->>CID: POST validate_firebase_id_token {token}
    Note over CID: verify_id_token()<br/>phone in token must match session phone<br/>(or user.phone_number)
    Note over CID: session caller: session.is_phone_validated = True
```

- Accepts a session token or Basic auth. For a logged-in user it only checks the phone number and changes nothing.
- Errors: 400 `MISSING_TOKEN`, `FAILED_VALIDATING_TOKEN`, `INVALID_TOKEN` or `PHONE_MISMATCH`.

### 2. Session SMS (device setup)

Fallback for device setup. The person has no account login yet, so the code belongs to the `ConfigurationSession`.

```mermaid
sequenceDiagram
    participant App as Mobile app
    participant CID as ConnectID
    participant SMS as Twilio SMS
    App->>CID: POST send_session_otp (Bearer session token)
    Note over CID: SessionPhoneDevice(phone, session).generate_challenge()
    CID->>SMS: send_sms(phone, code)
    SMS-->>App: SMS with code
    App->>CID: POST confirm_session_otp {otp}
    Note over CID: verify_token(otp) → session.is_phone_validated = True
```

- Rate limited: 429 `RATE_LIMITED` with `retry_after_seconds`.
- Wrong code: 401 `INCORRECT_OTP` with `attempts_left`. After the last attempt: 401 `OTP_LIMIT_EXCEEDED` with `retry_after_seconds`.
- Flows 1 and 2 are how a session gets `is_phone_validated`, which `complete_profile`, `check_user_similarity`, `confirm_backup_code`, `complete_recovery`, `send_email_otp` and `verify_email_otp` require. Phone numbers starting with `TEST_NUMBER_PREFIX` (demo users) start out validated.

### 3. Primary phone (logged in)

Used by Manage Profile when the user must verify their phone before changing their email and Firebase is not used.

```mermaid
sequenceDiagram
    participant App as Mobile app
    participant CID as ConnectID
    participant SMS as Twilio SMS
    App->>CID: POST validate_phone (Basic auth)
    Note over CID: PhoneDevice(user.phone_number)<br/>.generate_challenge(suppress_rate_limit=False)
    CID->>SMS: send_sms(phone_number, code)
    SMS-->>App: SMS with code
    App->>CID: POST confirm_otp {token}
    Note over CID: verify_token(token) → user.phone_validated = True
```

- Rate limited: 429 `RATE_LIMITED` with `retry_after_seconds`.
- Wrong code: same as Session SMS.

### 4. Email

Both endpoints are behind the `EMAIL_OTP_VERIFICATION` waffle switch and return 404 while it is off. The device type follows the caller: a setup session gets a `SessionEmailOTPDevice`, a logged-in user gets a `UserEmailOTPDevice`.

```mermaid
sequenceDiagram
    participant App as Mobile app
    participant CID as ConnectID
    participant Mail as Email
    App->>CID: POST send_email_otp {email} (session or Basic auth)
    Note over CID: Session/UserEmailOTPDevice(email).generate_challenge()
    CID->>Mail: send_email_otp_message(email, code)
    Mail-->>App: email with code
    App->>CID: POST verify_email_otp {email, otp}
    Note over CID: verify_token(otp) → session.verified_email<br/>or user.email
```

- Session callers get 403 `PHONE_NOT_VALIDATED` until flow 1 or 2 has succeeded.
- Rate limited: 429 `RATE_LIMITED` with `retry_after_seconds`.
- Wrong code: 401 `INCORRECT_OTP` / `OTP_LIMIT_EXCEEDED`.
- During account recovery, until the backup code is verified, `send_email_otp` ignores the submitted address and uses the email on record. `verify_email_otp` returns 403 `NOT_ALLOWED`; the code is checked by `recover/complete_recovery` instead (`_verify_recovery_email_otp`).
- A verified email on a setup session is copied to the new user by `complete_profile`.

## Support lookup from CommCare Connect

For a user whose Session SMS (flow 2) never arrived. Support staff use the "Connect OTPs" page in CommCare Connect (`RetrieveUserOTPView`), which calls `GenerateManualOTP` with Connect's client credentials. Nothing is sent.

```mermaid
sequenceDiagram
    participant Connect as CommCare Connect
    participant CID as ConnectID
    Connect->>CID: GET generate_manual_otp?phone_number=...
    Note over CID: newest SessionPhoneDevice for that phone
    Note over CID: code and session now expire in 4 hours<br/>has_manual_otp = True
    CID-->>Connect: {otp}
```

- Returns 404 `SESSION_NOT_FOUND` if there is no device or its session has expired. This happens if the app used Firebase and never called `send_session_otp`.
- The user then enters the code in the app, which submits it to `confirm_session_otp`.
- `has_manual_otp` is only used for monitoring.

## Removed endpoints

The current Android app calls none of these, and no release since CommCare 2.57.0 (June 2025) has. They were removed:

- Old account recovery, which needed no auth and tracked progress in `RecoveryStatus`: `recover`, `recover/confirm_otp`, `recover/confirm_pin`, `recover/reset_password`, `recover/confirm_password`. Recovery now goes through `start_configuration` and `recover/complete_recovery`.
- Old sign-up: `register` and `change_phone`. Sign-up now goes through `start_configuration`.
- Payment phone verification: `profile/payment_phone_number` (which also made a paid Twilio carrier lookup) and `profile/confirm_payment_otp`. The app never called them.
- Recovery phone OTPs: `validate_secondary_phone`, `confirm_secondary_otp`, `recover/secondary`, `recover/confirm_secondary_otp`.
- SMS-token account deactivation: `recover/initiate_deactivation`, `recover/confirm_deactivation`.

## Related code

- `users/models.py`: `BaseOTPDevice`, `BasePhoneDevice`, `PhoneDevice`, `SessionPhoneDevice`, `BaseEmailOTPDevice`, `ConfigurationSession`
- `users/views.py`: all views above
- `users/auth.py`: `SessionTokenAuthentication`, `DeviceBasicAuthentication`
- `users/const.py`: `MAX_OTP_VERIFY_ATTEMPTS`, `MAX_OTP_BURN_COOLDOWN_HOURS`, `ErrorCodes`
- `delivery/`: `DeliveryChannel`, which sends a phone OTP by SMS or WhatsApp with the same checks for both, and the errors and `SendResult` every channel shares
- `sms/`: `send_sms()` and the SMS vendor registry
- `whatsapp/`: `send_otp()`, the WhatsApp send
- `users/email_utils.py`: email delivery
