# Starter account actions (Phase 3 preview)

Use a compatible Auth candidate and apply its `migrations/account-actions.sql` alongside the users table. Configure a real database or Redis queue, a queue worker, and a private mail transport. The default null queue or mail driver does not deliver codes. Production needs shared Auth rate limiting and normal CSRF protection for browser clients; do not exempt cookie-authenticated routes. Test delivery with disposable accounts before enabling the feature.

All endpoints are POST under `/api/v2/account-actions`:

| Path | Body | Result |
| --- | --- | --- |
| `/email/request` | `email` | Generic 202, whether or not the account exists |
| `/password/request` | `email` | Generic 202, whether or not the account exists |
| `/email/confirm` | `token` | 200 on success, 422 for an invalid or expired code |
| `/password/confirm` | `token`, `password` | 200 on success, 422 for invalid input |

Rate limits apply to requests and confirmations. The queue carries the address and purpose, never the token. The worker looks up the recipient, issues a code, and sends it directly through the configured transport. Do not log confirmation bodies or email contents. Schedule pruning of expired account-action records.

Password reset increments the credential version and clears the stored `remember_token` digest in the same transaction. Ensure existing databases add the nullable `remember_token` column (64 characters) before enabling reset; the starter's entity mapping declares it for new schemas. A local SQLite guard test covers existing session and remember-me revocation. Other authentication guards and deployed starter kits still need verification. HTTP routing and CSRF require a compatible framework candidate and must be checked with the real deployment configuration.
