# ADR-0001: Cap OTP sends per phone number and per destination country

**Status:** Accepted

**Author:** Chris Smit · **Created:** 2026-12-15

## Context

Every OTP sent by SMS or WhatsApp costs money, and the OTP endpoints can be called before a user has an account. That makes them a target for SMS pumping: a caller makes ConnectID send many codes, to one number or to many numbers in one country. The resend cooldown doesn't stop this, because it is kept per OTP device, and each new configuration session gets a new device.

A limit that stops an attack in a country also blocks every real user there. So the limits must be changeable without a deploy, and the team must hear when a country nears or reaches its limit. ConnectID runs in several processes on several hosts, so the counts must be shared between them.

## Decision

We will count every OTP send against a per-number and a per-country limit, each with an hourly and a daily window, before the vendor is called.

- **Per number** (`sms:number:<e164>`): `SMS_NUMBER_HOURLY_LIMIT` (default 5) and `SMS_NUMBER_DAILY_LIMIT` (default 10). Every channel shares this count.
- **Per country, per channel** (`sms:country:<cc>`, `whatsapp:country:<cc>`): `PHONE_COUNTRY_HOURLY_LIMIT` (default 50) and `PHONE_COUNTRY_DAILY_LIMIT` (default 300). New configuration sessions have their own country count (`configuration_session:country:<cc>`) with the same settings, because a session can lead to a Firebase SMS that ConnectID doesn't send.
- A number whose country isn't in `SMS_SUPPORTED_COUNTRY_CODES` is refused with 403 `UNSUPPORTED_COUNTRY` before anything is counted. An empty list allows every country. Numbers starting with `TEST_NUMBER_PREFIX` skip every check.
- The number limit is checked before the country limit. A block answers 429 `RATE_LIMITED` with `retry_after_seconds`, except the WhatsApp country limit, which ADR-0002 answers with 503.
- A blocked attempt isn't counted against the limit that blocked it. An attempt the number limit allowed still counts against the number when the country limit then blocks it. A send the vendor rejects still counts against the number and the country.
- The counts are fixed-window counters in a shared Redis cache. If Redis can't be reached, the send is allowed and the failure is reported to Sentry.
- The limits and the country list are constance settings, changed in Django admin without a restart.
- Every block is logged, without the full phone number. Country limits also report to Sentry when a count reaches `RATE_LIMIT_WARN_FRACTION` (default 0.8) of the limit, and at the first block, once per window each.

## Consequences

- An attack on one country can block real users there for up to a day, but doesn't affect other countries.
- The WhatsApp country limit being reached doesn't block SMS in that country, and the reverse.
- A caller can't get more codes sent to a number by switching channel.
- `SMS_SUPPORTED_COUNTRY_CODES` and the `SMS_NUMBER_*` limits also govern WhatsApp, despite their names.
- Retrying while blocked doesn't use up a longer window, so an hourly block doesn't turn into a daily one.
- A vendor outage uses up the allowance of the numbers and countries that retry during it.
- A Redis outage turns the limits off rather than stopping all OTPs.
- Fixed windows allow up to twice a limit in the minutes around a window boundary.
- `RATE_LIMITED`, `UNSUPPORTED_COUNTRY` and `retry_after_seconds` are a contract with the app.

## Alternatives considered

- Rely on the resend cooldown alone — rejected because a caller gets a new device, and so no cooldown, with each new configuration session.
- Count blocked attempts too — rejected because retries during an hourly country block then used up the daily limit and blocked the whole country for the rest of the day.
- Give back the number and country counts when the vendor rejects a send — rejected because a number the vendor always rejects could then be retried without limit.
- A per-number limit per channel — rejected because a caller could double the codes sent to a number by alternating channels.
- One country limit for all channels — rejected because a WhatsApp spike in a country would then block SMS there.
- Refuse sends when Redis can't be reached — rejected because a cache outage would stop every registration and recovery.
- Set the limits in env vars — rejected because blocking a country during an attack then needs a deploy.
