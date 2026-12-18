# The mobile identity API

The endpoint phones use for Identity Services: `GET identity/applications/` (`identity/config.py`). It
answers 404 while the `identity_services` switch is off.

## Sign-in

PersonalID's Basic password only (`users.auth.DeviceBasicAuthentication`), not connect-id's default authenticators,
so an OAuth bearer token is refused and nothing reads a request's body before the view does. An inactive account
fails Basic itself; a locked one is refused by `identity.permissions.UsableAccount`, with `LOCKED_ACCOUNT`, since
locking the account is how a stolen phone is cut off. Both are 401.

Each endpoint keeps the default throttles and adds its own scope (`identity/throttles.py`):

| Scope | Endpoint | Rate |
|---|---|---|
| `identity_config` | `GET identity/applications/` | 120/hour |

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
