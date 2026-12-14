# Architecture Decision Records

An ADR records one significant decision: what was decided, why, and what was rejected. See "Architecture Decision Records" in [CLAUDE.md](../../CLAUDE.md) for when to write one. Start from [\_template.md](_template.md), or run `/create-adr` in Claude Code.

Accepted ADRs are not edited. To reverse one, write a new ADR and mark the old one Superseded.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-one-send-path-for-every-otp-channel.md) | Send phone OTPs by every channel through one path with shared checks | Proposed |
| [0002](0002-app-chooses-the-otp-channel.md) | Let the app choose the OTP channel and never fall back on the server | Proposed |
