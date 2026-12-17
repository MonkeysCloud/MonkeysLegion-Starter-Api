# MonkeysLegion Api starter (private candidate)

This project is a private review baseline, not a released starter. It carries the skeleton examples and the Phase 3 account-action integration. The latter requires the unpublished Auth candidate and its migration. Do not use this candidate with production data. The API auth routes require the matching Auth and framework candidates; published dependencies alone do not enable the preview.

```sh
cp .env.example .env
composer install --no-scripts
composer test
```

The `/api/v2/auth` endpoints include `POST /login`, `/refresh`, `/two-factor`, and `/logout`. Login returns an access/refresh pair or a 202 challenge response. Submit the challenge token with the code, and keep token responses out of logs. Logout requires a bearer access token and invalidates tokens across devices. It does not separately clear browser remember-me credentials. Keep CSRF protection enabled for cookie-based clients. The integration test exercises route discovery, session cookies, CSRF, and the login/refresh/logout flow with PDO SQLite and local framework/Auth candidates. It assembles the middleware stack in-process; it also covers TOTP sign-in for a pre-enrolled account. Enrollment and one-time recovery codes are enabled in the private candidate only. Full deployment, browser, and real transport verification are still required.

For disposable staging, apply `database/migrations/totp-enrollment.sql` and make `users.two_factor_secret` a nullable text column. Install the candidate KeyRing/Encrypter binding. Send a valid bearer token and session CSRF token to `POST /api/v2/auth/two-factor/enrollment/begin` with the current password, then submit `setup_token` and the first authenticator `code` to `/api/v2/auth/two-factor/enrollment/confirm`. The provisioning URI expires after ten minutes. Activation revokes the old credential version and returns eight recovery codes once; store them privately. A recovery code can be used in place of an authenticator code at `/api/v2/auth/two-factor`. Schedule deletion of expired setup rows. To replace the set, POST to `/api/v2/auth/two-factor/enrollment/recovery-codes`; to disable TOTP, POST to `/api/v2/auth/two-factor/enrollment/disable`. Both require a bearer token, session CSRF, current `password`, and a fresh authenticator `code` (not a recovery code or a code already used to sign in). Both clear remember-me state and invalidate existing credential versions; sign in again afterward. Disabling deletes all recovery codes.

Use [the account-action setup guide](docs/guides/starter-account-actions.md) for database and delivery prerequisites. For release, verify the final package constraints in a clean Composer install and run protected staging security, browser, mail, and queue checks. Never commit local environment or Composer overrides.
