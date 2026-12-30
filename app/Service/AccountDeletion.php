<?php

declare(strict_types=1);

namespace App\Service;

use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Encryption\Encrypter;
use PDO;

final readonly class AccountDeletion
{
    public function __construct(
        private ConnectionInterface $connection,
        private PasswordHasher $passwords,
        private TotpProvider $totp,
        private Encrypter $encrypter,
        private ChallengeReplayStoreInterface $replay,
    ) {
    }

    public function delete(
        int $id,
        int $version,
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $code,
    ): bool {
        if ($password === '' || strlen($password) > 72 || str_contains($password, "\0")) {
            return false;
        }
        return AccountTransaction::run($this->connection->pdo(), function (PDO $db) use ($id, $version, $password, $code): bool {
            $row = AccountTransaction::lockUser($db, $id);
            if ($row === null || (int) $row['token_version'] !== $version
                || !$this->passwords->verify($password, (string) $row['password_hash'])) {
                return false;
            }
            if (is_string($row['two_factor_secret']) && !$this->verifyTotp($id, $row['two_factor_secret'], $code)) {
                return false;
            }

            // Add application-owned cleanup here on the same connection, or use FK cascades.
            StarterAccountService::deleteActionsFor($db, $id);
            $db->prepare('DELETE FROM auth_totp_enrollments WHERE user_id = ?')->execute([$id]);
            $db->prepare('DELETE FROM auth_totp_recovery_codes WHERE user_id = ?')->execute([$id]);
            $delete = $db->prepare('DELETE FROM users WHERE id = ?');
            $delete->execute([$id]);
            if ($delete->rowCount() !== 1) {
                throw new \RuntimeException('Expected to delete exactly one account.');
            }
            return true;
        });
    }

    private function verifyTotp(int $id, #[\SensitiveParameter] string $stored, #[\SensitiveParameter] string $code): bool
    {
        if (!$this->replay instanceof TotpReplayStoreInterface || preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            return false;
        }
        $secret = str_starts_with($stored, 'enc:v1:') ? $this->encrypter->decryptString(substr($stored, 7)) : $stored;
        $step = $this->totp->matchingStep($secret, $code);
        // Auth state is outside SQL: even after a rollback this code cannot be retried.
        return $step !== null && $this->replay->advanceTotpStep($id, $step);
    }
}
