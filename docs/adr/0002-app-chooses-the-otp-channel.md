# ADR-0002: Let the app choose the OTP channel and never fall back on the server

**Status:** Proposed

**Author:** Chris Smit · **Created:** 2026-12-14

**Extends:** [ADR-0001](0001-one-send-path-for-every-otp-channel.md)

## Context

With WhatsApp as a second channel for phone OTPs (ADR-0001), something must decide which channel a code goes by and what happens when WhatsApp fails. WhatsApp can fail for reasons SMS doesn't share: missing settings, Meta refusing the message or being unreachable, or the WhatsApp country limit. Older app versions send no request body to the OTP endpoints and must keep getting SMS. The user should know which channel to look at for the code.

## Decision

We will let the app choose the channel per request, and have ConnectID send by that channel only.

- `send_session_otp` and `validate_phone` take an optional `channel` field, `sms` or `whatsapp`. No body, or a missing, `null` or empty `channel`, means `sms`.
- On success both answer 200 with `{"channel": "<channel used>"}`.
- The `whatsapp_otp` waffle switch controls whether the app offers WhatsApp. It is global and is returned with the other toggles. When it is off, a WhatsApp request gets 422 `WHATSAPP_SEND_FAILED`.
- When WhatsApp can't send (missing settings, a vendor failure, or the WhatsApp country limit), the endpoints answer 503 `WHATSAPP_UNAVAILABLE`. Meta's error code is logged, not returned.
- ConnectID never switches to SMS by itself. The app handles both WhatsApp error codes by offering SMS.
- A failed send creates no cooldown, so the app can ask for SMS straight away.
- A failed SMS send stays a 500, because there is no other channel to offer.

## Consequences

- The user always knows which channel the code went by.
- Requests without a `channel` behave exactly as before, so old app versions need no change.
- A WhatsApp failure costs one extra request from the app before an SMS goes out.
- The fallback behaviour lives in the app, so changing it needs an app release.
- WhatsApp can be turned off for everyone at once with the switch, but not per country or per user.
- The response shape and the `WHATSAPP_*` error codes are a contract with the app.

## Alternatives considered

- Fall back to SMS on the server when WhatsApp fails — rejected because the user would wait on WhatsApp for a code sent by SMS, and SMS costs would rise without the app knowing.
- A separate endpoint per channel — rejected because both channels share the device, code and limits, and the endpoints differ only by channel.
- Choose the channel on the server by country — rejected because the user knows best whether they have WhatsApp.
- Return 429 when the WhatsApp country limit is reached — rejected because SMS has its own country limit and may still have room, so the app should offer it rather than wait.
