# Connect-ID

Django REST API backend for personal identity and digital credential management, part of the CommCare Connect ecosystem by Dimagi.

## Commands

```bash
# Dev setup
cp .env_template .env              # then fill in values
docker compose up                  # PostgreSQL on :5433, Redis on :6379
uv sync                            # create .venv and install deps (incl. dev) from uv.lock
uv run ./manage.py migrate         # or activate: source .venv/bin/activate
uv run ./manage.py runserver

# Dependencies (uv)
uv add <pkg>                       # add a runtime dependency
uv add --dev <pkg>                 # add a dev dependency
uv lock                            # re-resolve uv.lock after editing pyproject.toml

# Tests
pytest                             # all tests (uses --reuse-db by default)
pytest users/tests/test_views.py   # specific file
pytest -k test_name                # specific test

# Code quality (all run via pre-commit)
pre-commit run -a                  # run all hooks
ruff format .                      # format (line-length: 119)
ruff check --fix .                 # lint + sort imports

# Celery
celery -A connectid.celery_app worker -B -l INFO
```

## Architecture

```
connectid/          # Django project settings, URLs, WSGI/ASGI, Celery config
users/              # Core app: auth, registration, credentials, phone validation
identity/           # Identity Services (biometric vault PoC): tenants, vaults, Applications, the action ledger.
                    # Action IDs and vault keys are parsed only by identity/loop.py (the ID loop); everything
                    # else keeps them as opaque strings
messaging/          # Messages, channels, notifications (FCM push)
flags/              # Feature toggles (django-waffle)
payments/           # Payment/transaction tracking
services/ai/        # OpenChatStudio integration (name similarity)
utils/              # Shared helpers: SMS, notifications, middleware, app integrity
  app_integrity/    # Google Play Integrity verification
test_utils/         # Test decorators and helpers
scripts/            # Local developer tools: the identity harness and scripted phone, which the identity tests import
docker/             # Entrypoint scripts (start, start_migrate, start_celery)
deploy/             # Kamal 2 deployment config (deploys run from CI only, see README)
```

## Key Files

- `connectid/settings.py` - All Django settings, env var configuration
- `connectid/urls.py` - Root URL routing
- `users/models.py` - ConnectUser (custom user model), UserKey, PhoneDevice, Credential models
- `users/views.py` - Main API endpoints (~1000 lines)
- `conftest.py` - Shared pytest fixtures (user, authed_client, oauth_app, etc.)
- `docs/runtime-config.md` - Settings editable in Django admin without a restart (country blocks, SMS limits), and how to add one
- `docs/security-logging.md` - Security events (failed logins, refusals, account changes): fields, the event list, and how to add one
- `docs/otp-flows.md` - Every OTP send/confirm endpoint, the device model behind it, auth per caller, and rate-limit/attempt rules
- `docs/identity/vault-channel.md` - PersonalID's SQS channel to the identity vault: what it sends, what it applies from the outbox, retries and dead letters, the identity admin functions and commands, and what's logged
- `docs/identity/mobile-api.md` - The mobile identity endpoints: Basic-only sign-in, the Application config, each submission check with its code, IDs and collisions, the 14-day grace, and what's stored and logged

## Tech Stack

- **Python 3.11**, Django 5.2 (LTS), Django REST Framework
- **PostgreSQL** + **Redis** (Celery broker/cache)
- **Celery** with beat scheduler for async tasks
- **OAuth2/OIDC** via django-oauth-toolkit
- **Firebase** (FCM push notifications)
- **Twilio** (SMS)
- **AWS S3** (photo storage)
- **Google Play Integrity** for app validation
- **django-waffle** for feature flags
- **Sentry** for error tracking

## Code Style

- Ruff formatter, line-length 119
- Ruff linter (E/W/F/I rules, line-length 119, excludes migrations) — import sorting replaces isort
- Pre-commit hooks enforce all of the above plus pyupgrade (3.11+) and django-upgrade (4.2)

## Gotchas

- **Custom user model**: `ConnectUser` extends AbstractUser. Phone number is the primary identifier, not email/username.
- **Phone-based auth**: Phone numbers must be unique among active users. Numbers with `TEST_NUMBER_PREFIX` bypass SMS sending.
- **Recovery pin**: Must use `set_recovery_pin()` method (hashes internally), never assign directly.
- **Celery is NOT eager by default**: `CELERY_TASK_ALWAYS_EAGER` defaults to `False` (env-overridable) and is not overridden in dev/test/CI, so `.delay()`/`.apply_async()` enqueue to the broker rather than running inline. In tests, call tasks directly or via `.apply()` to run them synchronously; a running worker + Redis broker are required for `.delay()` to actually execute.
- **API versioning**: Via Accept header, defaults to v2.0. v1.0 is deprecated but still supported.
- **App integrity**: Registration validates Google Play Integrity tokens (`@require_app_integrity` on `start_device_configuration`). Use `@skip_app_integrity_check` decorator in tests.
- **Running without external services**: `PLAYSTORE_INTEGRITY_DISABLED=True` (requires `DEBUG=True`), `CONNECT_DISABLED=True`, `SMS_DEFAULT_VENDOR=console` and `DEFAULT_FILE_STORAGE_BACKEND=django.core.files.storage.FileSystemStorage` each switch off one dependency. See the README.
- **File storage**: Django's storage API (`default_storage`), `storages.backends.s3.S3Storage` from django-storages by default. Never call boto3 directly for files.
- **Docker Compose PostgreSQL**: Runs on port **5433** (not 5432).
- **User lock vs deactivation**: `is_locked` (security lock from failed attempts) is separate from `is_active` (account deactivation).
- **Message status flow**: PENDING -> SENT_TO_SERVICE -> DELIVERED -> CONFIRMED_RECEIVED
- **Admin login lockout**: django-axes locks a username out of `/admin/login/` for 1 hour after 5 failures (settings in `connectid/settings.py`). `users.axes.AdminOnlyAxesHandler` makes axes ignore every other login (OAuth password grant, Basic auth), so API logins are never recorded or locked. Clear a lockout with `manage.py axes_reset_username <username>`. `AXES_ENABLED=False` switches it off.
- **AllowCIDRMiddleware**: Runs right after `LivenessProbeMiddleware` (which answers `/up` for any Host, because kamal-proxy health-checks with the container ID as the Host) and lets through a Host that is itself an IP in `DJANGO_ALLOWED_CIDR_NETS`. It does not look at the caller's address.
- **Request logging**: `utils.middleware.RequestLoggingMiddleware` (second in the stack) logs `request method=... route=... query=... status=... duration_ms=... user_id=... ip=... request_id=...` to the `connectid.requests` logger for every request except `/up`. Nothing the caller sent is logged as is: `route` is the URL pattern (`<unresolved>` when none matches), never the path, and `query` is the parameter names, never their values. `ip` is the client address as the throttles read it. `REQUEST_LOG_LEVEL=WARNING` turns it off.
- **Security logging**: Failed logins, refused requests, wrong OTPs and backup codes, and account changes (lock, unlock, recovery, PIN/password change) are logged as `security_event event=... ` lines by the `connectid.security` logger, with the `ip` and `request_id` of the request line. Log one with `utils.security_log.log_security_event(EVENT, user_id=...)`; it finds the request itself (`utils/request_context.py`). Never pass it a secret, a full phone number or an email. Every 401/403 gets an event: from `utils.rest_framework.exception_handler` for DRF views, else `request_denied` from the middleware. See `docs/security-logging.md`.
- **Production env**: plain config is `env.clear` in `deploy/config/deploy.yml`; secrets are the `connect-id/production` JSON secret in AWS Secrets Manager, listed with their type (plain/multiline/json) in `deploy/config/secrets.yml` and fetched by `deploy/.kamal/secrets` (one extract line per secret). Kamal expands `$NAME` in secrets and escapes newlines/backslashes, so values are managed with `uv run deploy/bin/production_secret.py list|set|check|import`, never by hand. A new env var the app reads must be in `secrets.yml`, `env.clear`, or `NOT_DEPLOYED` in `deploy/tests/test_production_secret.py`. See README "Production Deploy".
- **Continuous deploy**: `.github/workflows/deploy.yml` deploys every push to `main` to production once CI passes (via `workflow_run`, so it uses `github.event.workflow_run.head_sha`, not `github.sha`). Only the tip of `main` deploys (checked before queueing and again in the `recheck` step, which gates every later step), and deploys never overlap. Manual runs from the Actions tab must be on `main` and skip the checks. Merging a PR ships it, which is why `pr-checklist.yml` requires the "This PR can be deployed" box.
- **Automated PR review**: `.github/workflows/claude-code-review.yml` runs OpenCodeReview (rules in `.opencodereview/`), then a Claude review if that found nothing. Drafts are reviewed only with the `review-draft` label. Dependabot PRs get `.github/workflows/claude-dependabot.yml` instead, which runs the `dependabot-pr-review` skill (`.claude/skills/`) and posts a review comment. See `docs/automated-code-review.md`.
- **Rate limits**: SMS/OTP caps in `sms/limits.py` on `utils/rate_limit.py`. Every block is logged as a structured `rate_limit_*` line, and country limits report to Sentry. See `docs/rate-limits.md`. Never put a full phone number in `log_fields`.
- **Client IP**: DRF throttles read the client address `NUM_PROXIES` (env, default 2: the ALB, then kamal-proxy) entries from the right of X-Forwarded-For, so client-sent entries are ignored. It must equal the number of proxies in front of the app that append to that header.
- **Runtime settings**: Country lists (`SMS_SUPPORTED_COUNTRY_CODES`, `BLACKLISTED_COUNTRY_CODES`) and SMS/OTP limits are django-constance settings in the database, edited in admin at `/admin/constance/config/` without a restart. Read them via `constance.config`, not `django.conf.settings`. Their env vars only seed the value on first read. Cached in Redis (`constance` cache, fail-soft via `utils.cache.FailSoftRedisCache`); admin edits show at once, out-of-band DB edits within 5 minutes. In tests, set them on the autouse `config` fixture. See `docs/runtime-config.md`.
- **Health checks**: `/up` is the container liveness probe (no dependencies). `/status/` and `/status/celery/` (django-health-check, subsets in `connectid/health_checks.py`) are for the status page; `HEALTH_CHECK_TOKENS` gates them (`Authorization: Bearer <token>` header or `?token=`), answering 404 otherwise.
- **Identity changes**: every change to identity data goes through `identity/services.py`, which checks it, refuses it with `IdentityChangeRefused` and a code, or logs it as `identity_admin_action`. Admin actions and management commands only call it. See `docs/identity/vault-channel.md`.
- **Identity envelopes are never stored**: a phone's envelope lives only in its request and the vault's inbox message; the ledger keeps its SHA-256 and size. `identity/tests/test_schema.py` fails if a new identity column could hold one, and Sentry's identity hook strips request bodies and frame variables. See `docs/identity/mobile-api.md`.

## Testing

- pytest with pytest-django, `--reuse-db` enabled by default
- Factory Boy factories in each app (`users/factories.py`, `messaging/factories.py`, etc.)
- `test_utils/decorators.py` has `@skip_app_integrity_check` for bypassing integrity checks in tests
- CI runs linting + pytest against PostgreSQL 15
- `manage.py local_message_server` (DEBUG only) stands in for an external message server to test two-way messaging with a phone; implementation, usage README and tests in `messaging/management/commands/_local_message_server/`

## Environment

All config via env vars (see `.env_template`). Key ones:

- `DATABASE_URL` - PostgreSQL connection string
- `CELERY_BROKER_URL` / `RATE_LIMIT_REDIS_URL` - Redis URLs (the latter defaults to the former)
- `TWILIO_*` - SMS provider credentials
- `FCM_*` - Firebase Cloud Messaging credentials
- `GOOGLE_*` - Google Play Integrity / Analytics
- `OIDC_RSA_PRIVATE_KEY` - OAuth2/OIDC signing key
- `AWS_S3_PHOTO_BUCKET_NAME` - Profile photos bucket (`user_photos` storage)
- `AWS_S3_MESSAGE_ATTACHMENTS_BUCKET_NAME` - Encrypted message attachments bucket (`message_attachments` storage). Each bucket is a named storage in `settings.FILE_STORAGE_BUCKETS`, used as `storages["<alias>"]`; a model `FileField` uses a lazy `utils.storage.BucketStorage` instead (see that module). There is no `default` storage. Locally each bucket is a directory under `local_blobs/`
- `SENTRY_DSN` - Error tracking
- `HEALTH_CHECK_TOKENS` - Comma-separated tokens required on `/status/` as `Authorization: Bearer <token>` or `?token=` (open when unset)
- `MAPBOX_ACCESS_TOKEN` - Geolocation/country code detection
- `IDENTITY_VAULT_INBOX_URL`, `IDENTITY_VAULT_OUTBOX_URL`, `IDENTITY_VAULT_OUTBOX_DLQ_URL` - The identity vault's SQS queues (`identity/sqs.py`). Unset, nothing is sent to the vault and the outbox drain does nothing. `IDENTITY_VAULT_REGION` and `IDENTITY_VAULT_ENVIRONMENT` say where the vault is. `IDENTITY_SQS_ENDPOINT_URL` (DEBUG only) points them at a local SQS, such as a moto server; tests use moto through the `vault_queues` fixture
- `IDENTITY_CAPTURE_APP` - The identity app phones call out to, as JSON (`package`, `cert_sha256`, `min_version_code`), served in each Application config. Unset, `GET identity/applications/` lists no Applications; `scripts/identity_local.py` sets a local one
