# MonkeysLegion API Starter

[![Packagist](https://img.shields.io/packagist/v/monkeyscloud/monkeyslegion-starter-api.svg)](https://packagist.org/packages/monkeyscloud/monkeyslegion-starter-api)

A PHP starter for JSON APIs with attribute-based routes, example users and posts resources, and an access/refresh token flow. Built on [MonkeysLegion](https://github.com/MonkeysCloud/MonkeysLegion).

## Quick start

### Create the project

Requires PHP 8.4+, Composer 2, and the required PHP extensions (including DOM and SimpleXML). This starter declares Framework `^2.5` in [`composer.json`](composer.json). For an existing project, use the upgrade steps below instead of `create-project`.

```sh
composer create-project monkeyscloud/monkeyslegion-starter-api my-app
cd my-app
```

Composer creates `.env` from `.env.example` if needed and generates separate random values for missing or blank `APP_KEY` and `JWT_SECRET`. Existing non-empty values are kept. If you installed with `--no-scripts` or copied an older `.env`, run `php bin/bootstrap-env.php` before starting the server.

For deployed environments, manage both secrets separately in your deployment configuration. Never commit `.env`.

### Run locally without Docker

Configure `.env` for your database if you want to use features that need persistence.

```sh
composer serve
```

Open [http://localhost:8000](http://localhost:8000).

### Run with Docker Compose

After `composer create-project` and `cd my-app` above, start Docker Desktop (or Docker Engine with Compose v2), then run:

```sh
php bin/bootstrap-env.php --docker && docker compose up -d --build
```

The bootstrap fills in missing secrets, preserves existing keys, and switches untouched host service defaults to Docker defaults. It is safe to rerun. Review customized database or cache settings in `.env` before starting the stack. Do not commit `.env`.

Open [http://localhost:8000](http://localhost:8000). If the app is still starting, run `docker compose logs -f app`. Use `docker compose down` to stop the stack without deleting data. See the [Docker guide](docker/README.md) for the service URLs and troubleshooting.

For database-backed API endpoints, prepare your schema using the [database guide](docs/guides/database.md).

## Where to start in the code

Start in [`app/Controller/Api/`](app/Controller/Api/) for attribute routes, and use [`tests/Feature/`](tests/Feature/) for HTTP examples. The root page can boot without a populated database; configure persistence before exercising users, posts, or sign-in.

## What’s included

- `/api/v2/auth/login`, `/api/v2/auth/refresh`, `/api/v2/auth/two-factor`, and `/api/v2/auth/logout` are POST endpoints. Login returns tokens or a `202` response with a two-factor challenge. Logout requires a bearer access token. Keep credentials and token responses out of logs.
- [JWT device sessions](docs/guides/jwt-device-sessions.md) add opt-in listing and revocation of managed token families.
- [API passkeys](docs/guides/api-passkeys.md) add opt-in enrollment and sign-in for a trusted HTTPS frontend. Existing TOTP policy is unchanged.
- TOTP enrollment requires the [enrollment migration](database/migrations/totp-enrollment.sql), a nullable text column for `users.two_factor_secret`, and configured application encryption. Keep recovery codes private and leave CSRF protection enabled for cookie-based clients.

For email verification or password reset, see the [account-action setup guide](docs/guides/starter-account-actions.md). Test signed-out access, code delivery, and the deployment's security settings before enabling recovery in production.

## Deployment verification

CI verifies the runtime and browser flows on disposable loopback installations. These checks do not validate your deployed origin or mail provider. Before enabling account actions or passkeys, test the actual HTTPS origin and delivery through your production mail provider.

## Upgrade an existing app

Work on a branch, back up persistent data, and keep your app source and configuration. Do not install a new project over an existing app.

With MonkeysLegion CLI 2.10 or newer, run `php vendor/bin/ml upgrade:check --json` for a read-only compatibility checklist. `php vendor/bin/ml about` shows the installed framework and an offline support baseline. Use the [versioned documentation index](https://monkeyscloud.github.io/MonkeysLegion-Skeleton/llms.txt) to find the 2.x upgrade guide and support windows. The starter and its framework dependency have independent versions.

For optional source rewrites, install [MonkeysLegion Rector 1.x](https://packagist.org/packages/monkeyscloud/monkeyslegion-rector) as a development dependency (`composer require --dev monkeyscloud/monkeyslegion-rector:^1.0`). Use the `rector.php` example in the [2.x set documentation](https://github.com/MonkeysCloud/MonkeysLegion-Rector/tree/1.0.0#try-the-local-candidate) for app-owned PHP, then run `vendor/bin/rector process --dry-run` and review the proposed changes. Run your application tests before deploying.

## Tests and documentation

Run `bash tests/smoke-runtime.sh` from a configured install to verify CLI startup and the first HTTP request. Run `composer check` for PSR-12 style, PHPStan level 9, and PHPUnit. Use `composer cs-fix` to apply formatting. Enable PDO SQLite for the SQLite tests. CI also tests and audits the lowest and highest Composer resolutions on PHP 8.4 and 8.5.

See the [agent instructions](AGENTS.md), [local guides](docs/index.md), [versioned docs and `llms.txt`](https://monkeyscloud.github.io/MonkeysLegion-Skeleton/llms.txt) and [security reporting policy](SECURITY.md). This project is [MIT licensed](LICENSE).

## CSV, SQS, SMS, and push

- **SQS:** Install `aws/aws-sdk-php`, set `QUEUE_DEFAULT=sqs`, and configure `queue.stores.sqs` in `config/queue.mlc`. Prefer IAM role credentials. Create one standard SQS queue per application queue and one for failed jobs (by default `ml_queue-default` and `ml_queue-failed`). Set `QUEUE_VISIBILITY_TIMEOUT` higher than the worker timeout. See the [Queue guide](https://github.com/MonkeysCloud/MonkeysLegion-Queue#amazon-sqs).
- **CSV:** Inject `MonkeysLegion\Serializer\Serializer` and call `toCsv()` or `fromCsv()`. Configure the delimiter, BOM, and formula escaping in `config/serializer.mlc`. Formula escaping is enabled in this template; any apostrophe it adds remains when the CSV is read back.
- **SMS and push:** Add `"sms"` or `"push"` to `notifications.channels` in `config/notifications.mlc`. Leave credential fields `null` to read your provider’s credentials from the environment. Enable `ext-curl` (with HTTP/2 for APNs) and `ext-openssl` for push, and define `routeNotificationForSms()` or `routeNotificationForPush()` on the recipient. See the [Notifications guide](https://github.com/MonkeysCloud/MonkeysLegion-Notifications).

The queue defaults to the null store and notifications default to mail. Framework 2.5.1 also preserves raw values in explicit notification credential environment references. Never commit provider credentials.
