# Opt-in API passkeys

For a trusted browser frontend only. Passkeys are an alternative primary login for verified accounts without TOTP; they do not replace TOTP. The public password and MFA flows are unchanged. Native clients, browser-cookie authentication and iframe ceremonies are not supported.

1. Configure shared Redis auth state (`ext-redis` and `auth.state.driver = "redis"`) and enable `AUTH_DEVICE_SESSIONS_ENABLED=true`. Configure all instances consistently. See [managed JWT device sessions](jwt-device-sessions.md).
2. Back up the database. Apply `database/optional/passkey-ownership/{sqlite,mysql}.sql` after the users schema, with foreign keys enabled. MySQL 8.4 uses InnoDB and unsigned BIGINT user IDs. The migration does not convert existing WebAuthn tables. It is not automatic. Share neither tables nor the namespace with other starters.
3. Set `PASSKEYS_ORIGIN=https://frontend.example.com`, `PASSKEYS_RP_NAME`, and a stable `PASSKEYS_TENANT_ID`. The origin must be exact, with no path, trailing slash, or nonstandard port; its hostname is the RP ID. Allow that origin in `config/cors.mlc`, with JSON and Authorization headers and without credentials. Set `PASSKEYS_ENABLED=true`, rebuild compiled configuration if used, and restart all instances.

## Browser JSON contract

All routes are POST under `/api/v2/auth/passkeys`. Use `Content-Type: application/json` and `fetch(..., { credentials: 'omit' })`. Requests require the exact frontend Origin and do not accept Cookie. The four management routes require an active managed bearer token. Success uses `{ "data": ... }`; errors contain no assertions or credentials. Do not log request bodies, Authorization, or token responses in your app, proxy, or monitoring system.

| Path | JSON request | Success data |
| --- | --- | --- |
| `enroll/options` | `password` | `ticket`, `publicKey` |
| `enroll/finish` | `ticket`, `credential` | `id`, `created_at` |
| `login/options` | `email` | `ticket`, `publicKey` |
| `login/finish` | `ticket`, `credential` | Existing managed login envelope (`success`, `guard`, `tokens`) |
| `list` | `password`, `code` if TOTP is enabled | Array of `id`, `created_at` records |
| `remove` | `password`, `id` from list, `code` if TOTP is enabled | Empty array; sign in again on every device |

Decode `publicKey.challenge`, enrollment `user.id`, and descriptor IDs from standard base64 into byte arrays. Call `navigator.credentials.create({ publicKey })` or `navigator.credentials.get({ publicKey })` on the trusted top-level frontend. Send the returned base64url credential ID as `credential.id` and unpadded base64url values for `clientDataJSON` and `attestationObject` (enrollment) or `clientDataJSON`, `authenticatorData`, `signature` and optional `userHandle` (login), directly under `credential`. Hold the two-minute ticket in memory and restart after a failed or interrupted finish. Never put tickets or tokens in URLs. Use the normal refresh/device API for tokens; passkey tokens carry no special assurance claim or device User-Agent metadata.

Login options for ineligible accounts are non-usable placeholders. Descriptor lengths/count and timing may still expose enrollment; don't advertise these endpoints as enumeration-resistant. Account token-version changes (including password reset and TOTP changes) invalidate previously enrolled passkeys for login; password-confirmed re-enrollment replaces the old set. Removal revokes all existing tokens but preserves other currently eligible passkeys within this scope. Account deletion cascades to passkey data. Disabling these routes stops new passkey logins but does not revoke tokens already issued; revoke families if immediate logout is required. Leave the tables in place during rollout/rollback unless intentionally deleting all stored passkeys.

## Local verification

With Composer dependencies installed, PHP with `ext-redis` and `pdo_sqlite` (or `pdo_mysql`), Docker, Python 3, Node and OpenSSL, install Playwright 1.60.0 and Chromium. Point `ML_PLAYWRIGHT_MODULE` at the installed module and run `python3 tests/Browser/run-passkeys-api.py --database sqlite` or `--database mysql`. The fixture uses HTTPS loopback origins on distinct ports, a disposable database and real shared Redis. The nonstandard localhost frontend port is available only under the testing environment.
