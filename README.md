# MonkeysLegion Api starter (private candidate)

This project is a private review baseline, not a released starter. It carries the skeleton examples and the Phase 3 account-action integration. The latter requires the unpublished Auth candidate and its migration. Do not use this candidate with production data. The API auth routes require the matching Auth and framework candidates; published dependencies alone do not enable the preview.

```sh
cp .env.example .env
composer install --no-scripts
composer test
```

The `/api/v2/auth` endpoints include `POST /login`, `/refresh`, `/two-factor`, and `/logout`. Login returns an access/refresh pair or a 202 challenge response. Submit the challenge token with the code, and keep token responses out of logs. Logout requires a bearer access token and invalidates tokens across devices. It does not separately clear browser remember-me credentials. Keep CSRF protection enabled for cookie-based clients. The integration test exercises route discovery, session cookies, CSRF, and the login/refresh/logout flow with PDO SQLite and local framework/Auth candidates. It assembles the middleware stack in-process; it also covers TOTP sign-in for a pre-enrolled account. Enrollment and recovery codes are not enabled in this preview. Full deployment, browser, and real transport verification are still required.

Use [the account-action setup guide](docs/guides/starter-account-actions.md) for database and delivery prerequisites. For release, verify the final package constraints in a clean Composer install and run protected staging security, browser, mail, and queue checks. Never commit local environment or Composer overrides.
