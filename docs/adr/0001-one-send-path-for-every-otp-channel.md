# ADR-0001: Send phone OTPs by every channel through one path with shared checks

**Status:** Proposed

**Author:** Chris Smit · **Created:** 2026-12-14

## Context

ConnectID needs to send phone OTPs by WhatsApp as well as SMS. Until now, the SMS send itself skipped test numbers, refused unsupported countries and applied the per-number and per-country limits. Those checks keep costs down and stop abuse, and a new channel needs the same checks.

## Decision

We will send every phone OTP through one `DeliveryChannel`, with values `sms` and `whatsapp`, and let only the vendor call differ by channel.

- Every channel runs the same steps in the same order: skip numbers starting with `TEST_NUMBER_PREFIX`, refuse a channel whose settings are missing, refuse countries outside `SMS_SUPPORTED_COUNTRY_CODES`, then apply the per-number and per-country limits.
- Every channel raises the same errors: country not supported, rate limited, country rate limited, and send failed.
- The OTP device, the code, its validity, the resend cooldown and the confirm endpoints are the same for every channel. Switching channel re-sends the same code and doesn't reset the cooldown.
- Channels share the per-number limit (`sms:number:<e164>`) and the per-user limit (`otp:user:<id>`). Each channel has its own per-country limit (`sms:country:<cc>`, `whatsapp:country:<cc>`), with the same constance settings.
- The WhatsApp send uses a Meta Cloud API message template, with the code as its one parameter.

## Consequences

- A new channel gets test-number handling, country rules and limits without extra code; it only adds its send and a configured check.
- A user can't get more codes or more verification attempts by switching between SMS and WhatsApp.
- `SMS_SUPPORTED_COUNTRY_CODES` and the `SMS_NUMBER_*` limits also govern WhatsApp, despite their names.
- A WhatsApp send that Meta rejects still counts against the number's limit, so it reduces that number's SMS allowance too.
- One channel's country limit being reached doesn't block the other channel in that country.

## Alternatives considered

- Put the checks in each channel's send, as SMS did — rejected because each new channel would have to copy them and they would drift.
- A separate OTP device and code per channel — rejected because switching channel would give a second code and bypass the resend cooldown.
- Separate per-number limits per channel — rejected because a caller could double the codes sent to a number by alternating channels.
- One per-country limit for all channels — rejected because a WhatsApp outage or spike in a country would then block SMS there.
