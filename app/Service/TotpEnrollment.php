<?php

declare(strict_types=1);

namespace App\Service;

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
    ) {}

    /** @return array{setup_token: string, provisioning_uri: string}|null */
    public function begin(int $id, int $version, #[\SensitiveParameter] string $password): ?array
    {
        $db = $this->connection->pdo();
        $stmt = $db->prepare('SELECT email, password_hash FROM users WHERE id = ? AND token_version = ? AND two_factor_secret IS NULL');
        $stmt->execute([$id, $version]);
        $account = $stmt->fetch(PDO::FETCH_ASSOC);
        $stmt->closeCursor();
        if ($account === false || !$this->passwords->verify($password, (string) $account['password_hash'])) {
            return null;
        }

        $secret = $this->totp->generateSecret();
        $token = bin2hex(random_bytes(32));
        $db->prepare('INSERT INTO auth_totp_enrollments VALUES (?, ?, ?, ?, ?)')->execute([
            hash('sha256', $token), $id, $version, $this->encrypter->encryptString($secret), time() + 600,
        ]);
        return [
            'setup_token' => $token,
            'provisioning_uri' => $this->totp->getProvisioningUri($secret, (string) $account['email'], 'MonkeysLegion'),
        ];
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
            $db->prepare('DELETE FROM auth_totp_recovery_codes WHERE user_id = ?')->execute([$id]);
            $insert = $db->prepare('INSERT INTO auth_totp_recovery_codes (user_id, digest) VALUES (?, ?)');
            $codes = [];
            for ($i = 0; $i < 8; ++$i) {
                $code = strtoupper(bin2hex(random_bytes(16)));
                $insert->execute([$id, hash('sha256', $code)]);
                $codes[] = $code;
            }
            if (!$db->commit()) {
                throw new \RuntimeException('Could not commit enrollment.');
            }
            return $codes;
        } catch (\Throwable $error) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $error;
        }
    }
}
