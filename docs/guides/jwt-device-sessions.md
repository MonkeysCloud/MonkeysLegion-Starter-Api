# JWT device sessions

This API starter can opt in to managed JWT device sessions. Each completed sign-in creates a separate session; refreshing rotates credentials within that session. Revoking a session invalidates its access and refresh tokens without signing out the account's other devices. `POST /api/v2/auth/logout` still signs out **all** devices.

## Availability and setup

Off by default. The current stable Auth 2.3.0 does not contain [Auth #9](https://github.com/MonkeysCloud/MonkeysLegion-Auth/pull/9), which this feature requires. A normal Composer install continues to use stable dependencies. Leave `AUTH_DEVICE_SESSIONS_ENABLED` off until a compatible stable version is available; attempting to enable it without token-family support fails HTTP boot rather than falling back to unmanaged tokens.

With compatible Auth, set `AUTH_DEVICE_SESSIONS_ENABLED=true` (`device_sessions.enabled` in `config/device-sessions.mlc`), rebuild compiled configuration if you use it, and restart all instances. This uses the framework's shared auth state (`auth.state.driver = "redis"` and `config/redis.mlc`); use Redis with `ext-redis` for any deployment or PHP runtime that recreates the application between requests. In-memory state is suitable only for isolated tests or a single persistent local worker, not PHP-FPM or `php -S`. Do not split instances across different state stores, JWT secrets, Auth versions, or opt-in settings.

Existing unmanaged tokens are not migrated: they retain their original behavior elsewhere, but cannot call the device endpoints. Sign in again for managed credentials. Turning the flag off hides the endpoints and stops issuing new managed sessions, but does not revoke already-issued credentials. If rolling back to Auth without family validation, invalidate all outstanding JWTs (for example, rotate the JWT signing secret) before serving traffic with that version.

## HTTP contract

| Method and path | Success |
| --- | --- |
| `GET /api/v2/auth/devices` | `200` with `{ "data": [...] }`, most recently refreshed first |
| `DELETE /api/v2/auth/devices/{id}` | `204` with an empty body |

Both require `Authorization: Bearer <managed access token>`; refresh tokens and cookie sessions alone are not accepted. No account ID is accepted from the client. Use the session `id` returned by the list (32 lowercase hex characters). The list exposes `id`, `created_at`, `last_refreshed_at`, `expires_at` (Unix seconds), and optional `user_agent` (nullable, untrusted display text). It does not return credentials or refresh identifiers. Responses are not cacheable. Unknown, expired, already-revoked and foreign IDs return the same `404`. Missing or unacceptable credentials return `401`. With the feature off, requests that reach the controllers return `404`.

The existing session CSRF middleware still applies to DELETE (as it does to login, refresh and logout). Supply the application's matching session cookie and synchronizer token (`X-CSRF-Token`); when `Origin` is sent it must match the configured application origin. The cookie is not authorization for device operations. Do not disable CSRF globally to call these endpoints.

## Local verification against merged Auth #9

Use a disposable API checkout and PDO SQLite. The ignored Composer manifest and checkout below are for development only (both manifests use the same `vendor/`). The local solver label is the compatible installed version, **not** a published version of the feature.

```sh
composer install --no-interaction
git clone https://github.com/MonkeysCloud/MonkeysLegion-Auth.git local-packages/MonkeysLegion-Auth
git -C local-packages/MonkeysLegion-Auth switch --detach 2fcf3cbdab7958a6d60de8ab6e51a819e91f6228
cp composer.json composer.local.json
cp composer.lock composer.local.lock
COMPOSER=composer.local.json composer config repositories.local-auth --json \
  '{"type":"path","url":"local-packages/MonkeysLegion-Auth","options":{"symlink":true,"versions":{"monkeyscloud/monkeyslegion-auth":"2.3.0"}}}'
COMPOSER=composer.local.json composer update monkeyscloud/monkeyslegion-auth --no-interaction
test "$(cd vendor/monkeyscloud/monkeyslegion-auth && pwd -P)" = \
     "$(cd local-packages/MonkeysLegion-Auth && pwd -P)"
ML_REQUIRE_AUTH_DEVICE_SESSIONS=1 vendor/bin/phpunit tests/Feature/DeviceSessionsTest.php
composer reinstall monkeyscloud/monkeyslegion-auth --no-interaction
```

`ML_REQUIRE_AUTH_DEVICE_SESSIONS=1` makes a missing candidate or SQLite fail the managed integration test rather than skip it. The stable install can still exercise the default-off and incompatible-opt-in paths with `composer test`.

To run the same HTTP lifecycle against real Redis, start a disposable Redis on loopback and run:

```sh
ML_DEVICE_TEST_REDIS_PORT=16379 ML_REQUIRE_AUTH_DEVICE_SESSIONS=1 \
  vendor/bin/phpunit --fail-on-skipped --filter testLifecycleUsesStarterDi
```

Load ext-redis in the PHP configuration so it is available in PHPUnit's isolated child process. The test injects the real Redis token store under a random prefix; use a disposable instance, not an application Redis. This checks HTTP behavior backed by Redis, not hosted configuration or transport.
