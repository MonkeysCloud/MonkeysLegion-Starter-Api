<?php

declare(strict_types=1);

namespace App\Service;

use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Auth\Service\AccountActions;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Mlc\Config;
use PDO;

/** Account actions for the skeleton's users table; does not send mail or expose routes. */
final readonly class StarterAccountService
{
    private const SIGNED_BINDING = 'signed-reset:';

    public function __construct(
        private ConnectionInterface $connection,
        private PasswordHasher $hasher,
        private Config $config,
    ) {
    }

    /** Returns a credential for private delivery, or null if the account no longer exists. */
    public function issue(AccountAction $action, int $userId): ?string
    {
        return AccountTransaction::run($this->connection->pdo(), static function (PDO $db) use ($action, $userId): ?string {
            $account = self::account($db, $userId, true);
            if ($account === null || ($action === AccountAction::VerifyEmail && $account['email_verified_at'] !== null)) {
                return null;
            }
            $subject = self::binding($userId, (string) $account['email'], (int) $account['token_version']);
            return (new AccountActions($db))->issue($action, $subject);
        });
    }

    public function canIssueSignedPasswordReset(): bool
    {
        return SignedPasswordReset::fromConfig($this->config) !== null;
    }

    /** Issue for the exact email snapshot to which the caller will deliver the credential. */
    public function issueForEmail(AccountAction $action, string $email): ?string
    {
        $signer = null;
        if ($action === AccountAction::ResetPassword) {
            $signer = SignedPasswordReset::fromConfig($this->config)
                ?? throw new \LogicException('Password reset delivery requires a valid APP_KEY.');
        }

        $db = $this->connection->pdo();
        $stmt = $db->prepare('SELECT id FROM users WHERE email = ?');
        $stmt->execute([$email]);
        $id = $stmt->fetchColumn();
        $stmt->closeCursor();
        if ($id === false) {
            return null;
        }
        return AccountTransaction::run($db, static function (PDO $db) use ($id, $email, $action, $signer): ?string {
            $account = self::account($db, (int) $id, true);
            if ($account === null || $account['email'] !== $email
                || ($action === AccountAction::VerifyEmail && $account['email_verified_at'] !== null)) {
                return null;
            }
            $subject = self::binding((int) $id, $email, (int) $account['token_version']);
            $actions = new AccountActions($db);
            if ($signer === null) {
                return $actions->issue($action, $subject);
            }
            $expiry = time() + SignedPasswordReset::TTL;
            $token = $actions->issue($action, self::SIGNED_BINDING . $subject, SignedPasswordReset::TTL);
            return $signer->sign($token, $expiry);
        });
    }

    /** Remove raw and signed actions for every credential version and former email. */
    public static function deleteActionsFor(PDO $db, int $id): void
    {
        $db->prepare('DELETE FROM auth_account_actions WHERE subject LIKE ? OR subject LIKE ?')
            ->execute([$id . ':%', self::SIGNED_BINDING . $id . ':%']);
    }

    public function verifyEmail(#[\SensitiveParameter] string $token): bool
    {
        return $this->apply(AccountAction::VerifyEmail, $token, null);
    }

    public function resetPassword(
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] string $password,
    ): bool {
        if (preg_match('/\A[a-f0-9]{64}\z/', $token) === 1) {
            return $this->apply(AccountAction::ResetPassword, $token, $password);
        }
        $raw = SignedPasswordReset::fromConfig($this->config)?->verify($token, time());
        return $raw !== null && $this->apply(AccountAction::ResetPassword, $raw, $password, signed: true);
    }

    private function apply(
        AccountAction $action,
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] ?string $password,
        bool $signed = false,
    ): bool {
        $changed = false;
        $actions = new AccountActions($this->connection->pdo());
        // AccountActions rolls back the claim if its callback throws. A raw submission
        // of the embedded token must neither redeem nor burn a signed-only credential.
        $formatMismatch = new \DomainException('Unexpected account action credential format.');
        $apply = function (PDO $db, string $binding) use ($action, $password, $signed, $formatMismatch, &$changed): void {
            if (str_starts_with($binding, self::SIGNED_BINDING) !== $signed) {
                throw $formatMismatch;
            }
            if ($signed) {
                $binding = substr($binding, strlen(self::SIGNED_BINDING));
            }
            $id = (int) strstr($binding, ':', true);
            $account = self::account($db, $id);
            if ($account === null || !hash_equals(self::binding($id, $account['email'], $account['token_version']), $binding)) {
                return;
            }

            $now = gmdate('Y-m-d H:i:s');
            if ($action === AccountAction::VerifyEmail) {
                $stmt = $db->prepare(
                    'UPDATE users SET email_verified_at = ?, updated_at = ?'
                    . ' WHERE id = ? AND email = ? AND token_version = ? AND email_verified_at IS NULL',
                );
                $values = [$now, $now];
            } else {
                $stmt = $db->prepare(
                    'UPDATE users SET password_hash = ?, updated_at = ?, remember_token = NULL, token_version = token_version + 1'
                    . ' WHERE id = ? AND email = ? AND token_version = ?',
                );
                $values = [$this->hasher->hash($password ?? throw new \LogicException('A password is required.')), $now];
            }
            $stmt->execute([...$values, $id, $account['email'], $account['token_version']]);
            $changed = $stmt->rowCount() === 1;
        };
        try {
            return $actions->consume($action, $token, $apply) && $changed;
        } catch (\DomainException $error) {
            if ($error !== $formatMismatch) {
                throw $error;
            }
            return false;
        }
    }

    private static function binding(int $id, string $email, int $version): string
    {
        return $id . ':' . $version . ':' . hash('sha256', $email);
    }

    /** @return array{email: string, token_version: int, email_verified_at: ?string}|null */
    private static function account(PDO $db, int $id, bool $lock = false): ?array
    {
        $stmt = $db->prepare('SELECT email, token_version, email_verified_at FROM users WHERE id = ?'
            . ($lock && $db->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite' ? ' FOR UPDATE' : ''));
        $stmt->execute([$id]);
        /** @var array{email: string, token_version: int|string, email_verified_at: ?string}|false $row */
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        $stmt->closeCursor();
        if ($row === false) {
            return null;
        }
        return [
            'email' => (string) $row['email'],
            'token_version' => (int) $row['token_version'],
            'email_verified_at' => $row['email_verified_at'] === null ? null : (string) $row['email_verified_at'],
        ];
    }
}
