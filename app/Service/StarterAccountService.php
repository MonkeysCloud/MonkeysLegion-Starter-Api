<?php

declare(strict_types=1);

namespace App\Service;

use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Auth\Service\AccountActions;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use PDO;

/** Account actions for the skeleton's users table; does not send mail or expose routes. */
final readonly class StarterAccountService
{
    public function __construct(
        private ConnectionInterface $connection,
        private PasswordHasher $hasher,
    ) {}

    /** Returns a credential for private delivery, or null if the account no longer exists. */
    public function issue(AccountAction $action, int $userId): ?string
    {
        $db = $this->connection->pdo();
        $account = self::account($db, $userId);
        if ($account === null || ($action === AccountAction::VerifyEmail && $account['email_verified_at'] !== null)) {
            return null;
        }
        $subject = self::binding($userId, $account['email'], $account['token_version']);
        return (new AccountActions($db))->issue($action, $subject);
    }

    /** Issue for the exact email snapshot to which the caller will deliver the credential. */
    public function issueForEmail(AccountAction $action, string $email): ?string
    {
        $db = $this->connection->pdo();
        $stmt = $db->prepare('SELECT id, email, token_version, email_verified_at FROM users WHERE email = ?');
        $stmt->execute([$email]);
        $account = $stmt->fetch(PDO::FETCH_ASSOC);
        $stmt->closeCursor();
        if ($account === false || $account['email'] !== $email
            || ($action === AccountAction::VerifyEmail && $account['email_verified_at'] !== null)) {
            return null;
        }

        $subject = self::binding((int) $account['id'], $email, (int) $account['token_version']);
        return (new AccountActions($db))->issue($action, $subject);
    }

    public function verifyEmail(#[\SensitiveParameter] string $token): bool
    {
        return $this->apply(AccountAction::VerifyEmail, $token, null);
    }

    public function resetPassword(
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] string $password,
    ): bool {
        if (preg_match('/\A[a-f0-9]{64}\z/', $token) !== 1) {
            return false;
        }
        return $this->apply(AccountAction::ResetPassword, $token, $password);
    }

    private function apply(
        AccountAction $action,
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] ?string $password,
    ): bool {
        $changed = false;
        $actions = new AccountActions($this->connection->pdo());
        $consumed = $actions->consume($action, $token, function (PDO $db, string $binding) use ($action, $password, &$changed): void {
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
        });
        return $consumed && $changed;
    }

    private static function binding(int $id, string $email, int $version): string
    {
        return $id . ':' . $version . ':' . hash('sha256', $email);
    }

    /** @return array{email: string, token_version: int, email_verified_at: ?string}|null */
    private static function account(PDO $db, int $id): ?array
    {
        $stmt = $db->prepare('SELECT email, token_version, email_verified_at FROM users WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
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
