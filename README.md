# MonkeysLegion API Starter

A PHP starter for JSON APIs with attribute-based routes, example users and posts resources, and an access/refresh token flow. Built on [MonkeysLegion](https://github.com/MonkeysCloud/MonkeysLegion).

## Quick start

Requires PHP 8.4+, Composer 2, and a supported database for persistence. The project requires MonkeysLegion `^2.2` and installs dependencies from Packagist.

```sh
git clone https://github.com/MonkeysCloud/MonkeysLegion-Starter-Api.git
cd MonkeysLegion-Starter-Api
composer install
```

Composer creates `.env` from `.env.example` if needed and generates separate random values for missing or blank `APP_KEY` and `JWT_SECRET`. Existing non-empty values are kept. If you installed with `--no-scripts` or copied an older `.env`, run `php bin/bootstrap-env.php` before starting the server.

For deployed environments, manage both secrets separately in your deployment configuration. Never commit `.env`.

Set your database credentials in `.env` and prepare your application's schema using the [database guide](docs/guides/database.md). Run `composer serve` to start the local server on port 8000.

## What’s included

- `/api/v2/auth/login`, `/api/v2/auth/refresh`, `/api/v2/auth/two-factor`, and `/api/v2/auth/logout` are POST endpoints. Login returns tokens or a `202` response with a two-factor challenge. Logout requires a bearer access token. Keep credentials and token responses out of logs.
- [JWT device sessions](docs/guides/jwt-device-sessions.md) add opt-in listing and revocation of managed token families.
- [API passkeys](docs/guides/api-passkeys.md) add opt-in enrollment and sign-in for a trusted HTTPS frontend. Existing TOTP policy is unchanged.
- TOTP enrollment requires the [enrollment migration](database/migrations/totp-enrollment.sql), a nullable text column for `users.two_factor_secret`, and configured application encryption. Keep recovery codes private and leave CSRF protection enabled for cookie-based clients.

For email verification or password reset, see the [account-action setup guide](docs/guides/starter-account-actions.md). Test signed-out access, code delivery, and the deployment's security settings before enabling recovery in production.

## Tests and documentation

Run `composer test` with PDO SQLite enabled for SQLite tests. See the [framework guides](docs/index.md) and [security reporting policy](SECURITY.md). This project is [MIT licensed](LICENSE).
