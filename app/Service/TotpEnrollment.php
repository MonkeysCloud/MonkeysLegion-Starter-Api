<?php

declare(strict_types=1);

namespace App\Service;

use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Encryption\Encrypter;
use PDO;

final readonly class TotpEnrollment
{
    public function __construct(
        private ConnectionInterface $connection,
        private PasswordHasher $passwords,
        private TotpProvider $totp,
        private Encrypter $encrypter,
    ) {
    }

    /** @return array{setup_token: string, provisioning_uri: string}|null */
    public function begin(int $id, int $version, #[\SensitiveParameter] string $password): ?array
    {
        if ($password === '' || strlen($password) > 72 || str_contains($password, "\0")) {
            return null;
        }
        return AccountTransaction::run($this->connection->pdo(), function (PDO $db) use ($id, $version, $password): ?array {
            $lock = $db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' ? '' : ' FOR UPDATE';
            $query = $db->prepare('SELECT token_version, email, password_hash, two_factor_secret FROM users WHERE id = ?' . $lock);
            $query->execute([$id]);
            /** @var array{token_version: int|string, email: string, password_hash: string, two_factor_secret: ?string}|null $account */
            $account = $query->fetch(PDO::FETCH_ASSOC) ?: null;
            $query->closeCursor();
            if ($account === null || (int) $account['token_version'] !== $version || $account['two_factor_secret'] !== null
                || !$this->passwords->verify($password, (string) $account['password_hash'])) {
                return null;
            }
            $secret = $this->totp->generateSecret();
            $token = bin2hex(random_bytes(32));
            $db->prepare('INSERT INTO auth_totp_enrollments (digest, user_id, token_version, secret_ciphertext, expires_at)'
                . ' VALUES (?, ?, ?, ?, ?)')->execute([
                hash('sha256', $token), $id, $version, $this->encrypter->encryptString($secret), time() + 600,
            ]);
            return [
                'setup_token' => $token,
                'provisioning_uri' => $this->totp->getProvisioningUri($secret, (string) $account['email'], 'MonkeysLegion'),
            ];
        });
    }

    /** @return list<string>|null Recovery codes, shown only after successful confirmation. */
    public function confirm(int $id, int $version, #[\SensitiveParameter] string $token, #[\SensitiveParameter] string $code): ?array
    {
        if (preg_match('/\A[a-f0-9]{64}\z/', $token) !== 1 || preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            return null;
        }
        $db = $this->connection->pdo();
        if ($db->inTransaction() || $db->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('Enrollment requires its own exception-mode database transaction.');
        }
        $digest = hash('sha256', $token);
        $db->beginTransaction();
        try {
            $pending = $db->prepare('SELECT secret_ciphertext FROM auth_totp_enrollments WHERE digest = ? AND user_id = ? AND token_version = ? AND expires_at > ?');
            $pending->execute([$digest, $id, $version, time()]);
            $ciphertext = $pending->fetchColumn();
            $pending->closeCursor();
            if (!is_string($ciphertext) || !$this->totp->verify($this->encrypter->decryptString($ciphertext), $code)) {
                $db->rollBack();
                return null;
            }
            $claim = $db->prepare('DELETE FROM auth_totp_enrollments WHERE digest = ? AND user_id = ? AND token_version = ? AND expires_at > ?');
            $claim->execute([$digest, $id, $version, time()]);
            if ($claim->rowCount() !== 1) {
                $db->rollBack();
                return null;
            }
            $activate = $db->prepare('UPDATE users SET two_factor_secret = ?, remember_token = NULL, token_version = token_version + 1 WHERE id = ? AND token_version = ? AND two_factor_secret IS NULL');
            $activate->execute(['enc:v1:' . $ciphertext, $id, $version]);
            if ($activate->rowCount() !== 1) {
                $db->rollBack();
                return null;
            }
            $codes = self::replaceRecoveryCodes($db, $id, true);
            if (!$db->commit()) {
                throw new \RuntimeException('Could not commit enrollment.');
            }
            return $codes;
        } catch (\Throwable $error) {
            AccountTransaction::rollBackIfOpen($db);
            throw $error;
        }
    }

    /** @return list<string>|null Null on rejection; an empty list on successful disable. */
    public function manage(
        int $id,
        int $version,
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $code,
        bool $disable,
        TotpReplayStoreInterface $replay,
    ): ?array {
        if ($password === '' || strlen($password) > 72 || preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            return null;
        }
        $db = $this->connection->pdo();
        if ($db->inTransaction() || $db->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('TOTP management requires its own exception-mode database transaction.');
        }
        $lookup = $db->prepare('SELECT password_hash, two_factor_secret FROM users WHERE id = ? AND token_version = ?');
        $lookup->execute([$id, $version]);
        /** @var array{password_hash: string, two_factor_secret: ?string}|false $account */
        $account = $lookup->fetch(PDO::FETCH_ASSOC);
        $lookup->closeCursor();
        if ($account === false || !is_string($account['two_factor_secret'])
            || !$this->passwords->verify($password, (string) $account['password_hash'])) {
            return null;
        }
        $stored = $account['two_factor_secret'];
        $secret = str_starts_with($stored, 'enc:v1:') ? $this->encrypter->decryptString(substr($stored, 7)) : $stored;
        $step = $this->totp->matchingStep($secret, $code);
        if ($step === null || !$replay->advanceTotpStep($id, $step)) {
            return null;
        }

        // If the database change fails after claiming the step, require a new code on retry.
        $db->beginTransaction();
        try {
            $update = $db->prepare('UPDATE users SET two_factor_secret = ?, remember_token = NULL, token_version = token_version + 1'
                . ' WHERE id = ? AND token_version = ? AND two_factor_secret = ? AND password_hash = ?');
            $update->execute([$disable ? null : $stored, $id, $version, $stored, $account['password_hash']]);
            if ($update->rowCount() !== 1) {
                $db->rollBack();
                return null;
            }
            $codes = self::replaceRecoveryCodes($db, $id, !$disable);
            $db->prepare('DELETE FROM auth_totp_enrollments WHERE user_id = ?')->execute([$id]);
            if (!$db->commit()) {
                throw new \RuntimeException('Could not commit the TOTP change.');
            }
            return $codes;
        } catch (\Throwable $error) {
            AccountTransaction::rollBackIfOpen($db);
            throw $error;
        }
    }

    /** @return list<string> */
    private static function replaceRecoveryCodes(PDO $db, int $id, bool $generate): array
    {
        $db->prepare('DELETE FROM auth_totp_recovery_codes WHERE user_id = ?')->execute([$id]);
        if (!$generate) {
            return [];
        }
        $insert = $db->prepare('INSERT INTO auth_totp_recovery_codes (user_id, digest) VALUES (?, ?)');
        $codes = [];
        for ($i = 0; $i < 8; ++$i) {
            $code = strtoupper(bin2hex(random_bytes(16)));
            $insert->execute([$id, hash('sha256', $code)]);
            $codes[] = $code;
        }
        return $codes;
    }
}
