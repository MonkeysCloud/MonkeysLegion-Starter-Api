# JWT device sessions

This API starter can opt in to managed JWT device sessions. Each completed sign-in creates a separate session; refreshing rotates credentials within that session. Revoking a session invalidates its access and refresh tokens without signing out the account's other devices. `POST /api/v2/auth/logout` still signs out **all** devices.

## Availability and setup

Off by default. The starter explicitly requires stable MonkeysLegion Auth `^2.3.1`, which includes token-family support. A normal Composer install provides it without local overrides. Enabling device sessions with a token store that does not support token families fails HTTP boot rather than falling back to unmanaged tokens.

After configuring shared auth state, set `AUTH_DEVICE_SESSIONS_ENABLED=true` (`device_sessions.enabled` in `config/device-sessions.mlc`), rebuild compiled configuration if you use it, and restart all instances. This uses the framework's shared auth state (`auth.state.driver = "redis"` and `config/redis.mlc`); use Redis with `ext-redis` for any deployment or PHP runtime that recreates the application between requests. In-memory state is suitable only for isolated tests or a single persistent local worker, not PHP-FPM or `php -S`. Do not split instances across different state stores, JWT secrets, Auth versions, or opt-in settings.

Existing unmanaged tokens are not migrated: they retain their original behavior elsewhere, but cannot call the device endpoints. Sign in again for managed credentials. Turning the flag off hides the endpoints and stops issuing new managed sessions, but does not revoke already-issued credentials. If rolling back to Auth without family validation, invalidate all outstanding JWTs (for example, rotate the JWT signing secret) before serving traffic with that version.

## HTTP contract

| Method and path | Success |
| --- | --- |
| `GET /api/v2/auth/devices` | `200` with `{ "data": [...] }`, most recently refreshed first |
| `DELETE /api/v2/auth/devices/{id}` | `204` with an empty body |

Both require `Authorization: Bearer <managed access token>`; refresh tokens and cookie sessions alone are not accepted. No account ID is accepted from the client. Use the session `id` returned by the list (32 lowercase hex characters). The list exposes `id`, `created_at`, `last_refreshed_at`, `expires_at` (Unix seconds), and optional `user_agent` (nullable, untrusted display text). It does not return credentials or refresh identifiers. Responses are not cacheable. Unknown, expired, already-revoked and foreign IDs return the same `404`. Missing or unacceptable credentials return `401`. With the feature off, requests that reach the controllers return `404`.

The existing session CSRF middleware still applies to DELETE (as it does to login, refresh and logout). Supply the application's matching session cookie and synchronizer token (`X-CSRF-Token`); when `Origin` is sent it must match the configured application origin. The cookie is not authorization for device operations. Do not disable CSRF globally to call these endpoints.

## Local verification with published dependencies

Use PDO SQLite and a normal Composer install. The device-session tests cover the default-off routes, rejection of a store without token-family support, and the managed HTTP lifecycle (in-memory by default).

```sh
composer install --no-interaction
vendor/bin/phpunit --fail-on-skipped tests/Feature/DeviceSessionsTest.php
```

To run the full default suite with the device-session lifecycle backed by real Redis, start a disposable Redis on loopback (port `16379` in this example) and run:

```sh
ML_DEVICE_TEST_REDIS_PORT=16379 vendor/bin/phpunit --fail-on-skipped
```

Load ext-redis in the PHP configuration so it is available in PHPUnit's isolated child process. The test injects the real Redis token store under a random prefix; use a disposable instance, not an application Redis. This checks HTTP behavior backed by Redis, not hosted configuration or transport.
