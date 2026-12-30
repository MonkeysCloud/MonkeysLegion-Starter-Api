<?php

declare(strict_types=1);

namespace App\Service;

use App\Providers\DeviceSessionsProvider;
use Closure;
use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\DTO\AuthResult;
use MonkeysLegion\Auth\DTO\TokenPair;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\RedisTokenStorage;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\RelyingParty;
use MonkeysLegion\WebAuthn\DTO\UserEntity;
use MonkeysLegion\WebAuthn\Enum\UserVerification;
use MonkeysLegion\WebAuthn\Exception\InvalidAttestationException;
use MonkeysLegion\WebAuthn\Service\WebAuthnService;
use MonkeysLegion\WebAuthn\Storage\PdoChallengeStorage;
use MonkeysLegion\WebAuthn\Storage\PdoCredentialRepository;
use PDO;
use PDOStatement;
use RuntimeException;
use Throwable;

/**
 * @phpstan-import-type AccountRow from AccountTransaction
 * @phpstan-type Actor array{int, int, non-empty-string}
 * @phpstan-type LoginRow array{id: int|string, token_version: int|string, email_verified_at: ?string, two_factor_secret: ?string}
 * @phpstan-type OwnerRow array{raw_handle: string, account_version: int|string}
 * @phpstan-type CeremonyRow array{user_id: int|string, account_version: int|string, family_id: string}
 * @phpstan-type ClaimedCeremony array{user_id: int|string, account_version: int|string, family_id: string, raw_handle: string}
 * @phpstan-type OptionsResponse array{ticket: string, publicKey: array<string, mixed>}
 * @phpstan-type CredentialSummary array{id: string, created_at: int}
 */
final readonly class ApiPasskeys
{
    private const int TTL = 120;

    public function __construct(
        private ConnectionInterface $connection,
        private Config $config,
        private AuthService $auth,
        private UserProviderInterface $users,
        private TokenStorageInterface $tokens,
        private PasswordHasher $passwords,
        private TotpProvider $totp,
        private Encrypter $encrypter,
        private ChallengeReplayStoreInterface $replay,
    ) {
    }

    public function origin(): ?string
    {
        $origin = $this->config->getString('passkeys.origin') ?? '';
        $rp = $this->rp();
        return $this->config->getBool(DeviceSessionsProvider::ENABLED, false)
            && $this->tokens instanceof RedisTokenStorage
            && ($origin === 'https://' . $rp || $this->loopbackFixture($origin, $rp))
            && $rp === strtolower($rp) && filter_var($rp, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            && !filter_var($rp, FILTER_VALIDATE_IP) && !str_ends_with($rp, '.')
            && $this->tenant() !== '' && strlen($this->tenant()) <= 255
            && trim($this->config->getString('passkeys.rp_name') ?? '') !== '' ? $origin : null;
    }

    /** @return OptionsResponse */
    public function beginLogin(string $email): array
    {
        $ticket = bin2hex(random_bytes(32));
        $digest = self::digest($ticket);
        $db = $this->db();
        /** @var LoginRow|false $row */
        $row = self::query($db, 'SELECT id, token_version, email_verified_at, two_factor_secret FROM users WHERE email = ?', [$email])->fetch();
        if (is_array($row) && self::eligible($row)) {
            $owner = $this->owner($db, (int) $row['id']);
            if ($owner !== null && (int) $owner['account_version'] === (int) $row['token_version']) {
                $options = $this->verifier($db, $digest)->generateAuthenticationOptions($owner['raw_handle'], UserVerification::Required)->toArray();
                if (isset($options['allowCredentials'])) {
                    $this->remember($db, $digest, (int) $row['id'], (int) $row['token_version'], 'login', '');
                    return ['ticket' => $ticket, 'publicKey' => $options];
                }
            }
        }
        return ['ticket' => $ticket, 'publicKey' => [
            'challenge' => base64_encode(random_bytes(32)), 'rpId' => $this->rp(), 'timeout' => 60000,
            'userVerification' => 'required', 'allowCredentials' => [['type' => 'public-key', 'id' => base64_encode(random_bytes(32))]],
        ]];
    }

    /**
     * @param array<string, string> $assertion
     * @return array<string, mixed>|null
     */
    public function finishLogin(string $ticket, array $assertion): ?array
    {
        $db = $this->db();
        $digest = self::digest($ticket);
        $pending = $this->claim($db, $digest, 'login', null);
        if ($pending === null) {
            return null;
        }
        $id = (int) $pending['user_id'];
        $version = (int) $pending['account_version'];
        $source = $this->verifier($db, $digest)->verifyAuthentication($assertion, $pending['raw_handle'], UserVerification::Required);
        // Verify first in autocommit; fence account mutations before issuing a family.
        $user = null;
        $pair = null;
        try {
            return AccountTransaction::run($db, function (PDO $db) use ($source, $id, $version, &$user, &$pair): ?array {
                $row = $this->lock($db, $id);
                if ($row === null || (int) $row['token_version'] !== $version || !self::eligible($row)
                    || !$this->ownsActiveCredential($db, $id, $version, $source)) {
                    return null;
                }
                $user = $this->users->findById($id);
                if ($user === null || $user->getTokenVersion() !== $version) {
                    return null;
                }
                $pair = $this->auth->issueTokenPair($user);
                if ($pair->familyId === null) {
                    throw new RuntimeException('Managed passkey token issuance required.');
                }
                return AuthResult::success($user, $pair, 'jwt')->toArray();
            });
        } catch (Throwable $error) {
            $this->revokeUncommittedFamily($user, $pair);
            throw $error;
        }
    }

    private function revokeUncommittedFamily(?AuthenticatableInterface $user, ?TokenPair $pair): void
    {
        // Tokens remain private on both an uncertain Redis write and a failed SQL commit.
        if ($user !== null && $pair?->familyId !== null) {
            $this->auth->revokeTokenFamily($user, $pair->familyId);
        }
    }

    /**
     * @param Actor $actor User ID, account version, and device family.
     * @return OptionsResponse|null
     */
    public function beginEnrollment(array $actor, #[\SensitiveParameter] string $password): ?array
    {
        [$id, $version, $family] = $actor;
        $db = $this->db();
        $row = AccountTransaction::run($db, function (PDO $db) use ($id, $version, $family, $password): ?array {
            $row = $this->lock($db, $id);
            if ($row === null || (int) $row['token_version'] !== $version || !self::eligible($row) || !$this->active($id, $version, $family)
                || !$this->passwords->verify($password, $row['password_hash'])) {
                return null;
            }
            $owner = $this->owner($db, $id);
            if ($owner !== null && (int) $owner['account_version'] !== $version) {
                self::query($db, 'DELETE FROM api_passkey_owners WHERE user_id = ? AND tenant_id = ? AND rp_id = ?', [$id, $this->tenant(), $this->rp()]);
                $owner = null;
            }
            $handle = $owner['raw_handle'] ?? bin2hex(random_bytes(16));
            if ($owner === null) {
                self::query(
                    $db,
                    'INSERT INTO api_passkey_owners (user_id, tenant_id, rp_id, account_version, raw_handle, encoded_handle) VALUES (?, ?, ?, ?, ?, ?)',
                    [$id, $this->tenant(), $this->rp(), $version, $handle, base64_encode($handle)]
                );
            }
            return [$handle, $row['email']];
        });
        if ($row === null) {
            return null;
        }
        $ticket = bin2hex(random_bytes(32));
        $digest = self::digest($ticket);
        $registration = $this->verifier($db, $digest)->generateRegistrationOptions(new UserEntity($row[0], $row[1], $row[1]), userVerification: UserVerification::Required);
        $options = $registration->toArray();
        $user = $registration->user->toArray();
        $user['id'] = base64_encode($registration->user->id);
        $options['user'] = $user;
        $this->remember($db, $digest, $id, $version, 'enroll', $family);
        return ['ticket' => $ticket, 'publicKey' => $options];
    }

    /**
     * @param Actor $actor
     * @param array<string, string> $attestation
     * @return CredentialSummary|null
     */
    public function finishEnrollment(array $actor, string $ticket, array $attestation): ?array
    {
        [$id, $version, $family] = $actor;
        $db = $this->db();
        $digest = self::digest($ticket);
        $pending = $this->claim($db, $digest, 'enroll', $actor);
        if ($pending === null) {
            return null;
        }
        $register = function (PublicKeyCredentialSource $source) use ($db, $id, $version, $family): void {
            AccountTransaction::run($db, function (PDO $db) use ($source, $id, $version, $family): void {
                $row = $this->lock($db, $id);
                $owner = $this->owner($db, $id);
                if ($row === null || (int) $row['token_version'] !== $version || !self::eligible($row) || !$this->active($id, $version, $family)
                    || $owner === null || (int) $owner['account_version'] !== $version || $owner['raw_handle'] !== $source->userHandle) {
                    throw new InvalidAttestationException('Enrollment no longer authorized.');
                }
                $this->credentials($db)->register($source);
            });
        };
        return self::summary($this->verifier($db, $digest, $register)->verifyRegistration($pending['raw_handle'], $attestation, UserVerification::Required));
    }

    /**
     * @param Actor $actor
     * @return list<CredentialSummary>|null
     */
    public function manage(array $actor, #[\SensitiveParameter] string $password, #[\SensitiveParameter] string $code, ?string $credential): ?array
    {
        [$id, $version, $family] = $actor;
        return AccountTransaction::run($this->db(), function (PDO $db) use ($id, $version, $family, $password, $code, $credential): ?array {
            $row = $this->lock($db, $id);
            if ($row === null || (int) $row['token_version'] !== $version || !$this->active($id, $version, $family)
                || !$this->passwords->verify($password, $row['password_hash']) || !$this->proveTotp($id, $row['two_factor_secret'], $code)) {
                return null;
            }
            $owner = $this->owner($db, $id);
            if ($credential === null) {
                return $owner === null ? [] : array_map(static fn ($item) => self::summary($item->source), $this->credentials($db)->findByUserHandle($owner['raw_handle']));
            }
            if ($owner === null || !$this->credentials($db)->deleteForUser($credential, $owner['raw_handle'])) {
                return null;
            }
            // Free managed-family capacity as well as invalidating outstanding JWTs.
            // If SQL later rolls back, an early logout is safer than restoring revoked sessions.
            $this->tokens->removeAllForUser($id);
            self::query($db, 'UPDATE users SET token_version = token_version + 1 WHERE id = ?', [$id]);
            if ((int) $owner['account_version'] === $version && self::eligible($row)) {
                self::query(
                    $db,
                    'UPDATE api_passkey_owners SET account_version = ? WHERE user_id = ? AND tenant_id = ? AND rp_id = ?',
                    [$version + 1, $id, $this->tenant(), $this->rp()]
                );
            }
            return [];
        });
    }

    private function proveTotp(int $id, ?string $stored, #[\SensitiveParameter] string $code): bool
    {
        if ($stored === null) {
            return true;
        }
        if (!$this->replay instanceof TotpReplayStoreInterface || preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            return false;
        }
        $secret = str_starts_with($stored, 'enc:v1:') ? $this->encrypter->decryptString(substr($stored, 7)) : $stored;
        $step = $this->totp->matchingStep($secret, $code);
        return $step !== null && $this->replay->advanceTotpStep($id, $step);
    }

    private function active(int $id, int $version, string $family): bool
    {
        return $this->tokens instanceof RedisTokenStorage && $this->tokens->isFamilyActive($id, $version, $family);
    }

    /** @return AccountRow|null */
    private function lock(PDO $db, int $id): ?array
    {
        if ($db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite') {
            // Acquire a writer reservation before reading; no stale read-only SQLite transaction.
            self::query($db, 'UPDATE users SET token_version = token_version WHERE id = ?', [$id]);
        }
        return AccountTransaction::lockUser($db, $id);
    }

    /** @param LoginRow $row */
    private static function eligible(array $row): bool
    {
        return $row['email_verified_at'] !== null && $row['two_factor_secret'] === null;
    }

    private function ownsActiveCredential(PDO $db, int $id, int $version, PublicKeyCredentialSource $source): bool
    {
        $owner = $this->owner($db, $id);
        return $owner !== null && (int) $owner['account_version'] === $version && $owner['raw_handle'] === $source->userHandle
            && $this->credentials($db)->findById($source->credentialId)?->source->userHandle === $source->userHandle;
    }

    /** @return OwnerRow|null */
    private function owner(PDO $db, int $id): ?array
    {
        /** @var OwnerRow|false $row */
        $row = self::query(
            $db,
            'SELECT raw_handle, account_version FROM api_passkey_owners WHERE user_id = ? AND tenant_id = ? AND rp_id = ?',
            [$id, $this->tenant(), $this->rp()]
        )->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    private function remember(PDO $db, string $digest, int $id, int $version, string $operation, string $family): void
    {
        self::query($db, 'DELETE FROM api_passkey_ceremonies WHERE expires_at <= ?', [time()]);
        self::query(
            $db,
            'INSERT INTO api_passkey_ceremonies (digest, user_id, tenant_id, rp_id, account_version, operation, family_id, origin, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$digest, $id, $this->tenant(), $this->rp(), $version, $operation, $family, $this->origin(), time() + self::TTL]
        );
    }

    /**
     * @param Actor|null $actor
     * @return ClaimedCeremony|null
     */
    private function claim(PDO $db, string $digest, string $operation, ?array $actor): ?array
    {
        $where = 'digest = ? AND tenant_id = ? AND rp_id = ? AND operation = ? AND origin = ? AND expires_at > ?';
        $params = [$digest, $this->tenant(), $this->rp(), $operation, $this->origin(), time()];
        /** @var CeremonyRow|false $pending */
        $pending = self::query($db, 'SELECT user_id, account_version, family_id FROM api_passkey_ceremonies WHERE ' . $where, $params)->fetch(PDO::FETCH_ASSOC);
        $params[5] = time(); // Check expiry again at atomic deletion.
        if ($pending === false || ($actor !== null && [(int) $pending['user_id'], (int) $pending['account_version'], $pending['family_id']] !== $actor)
            || self::query($db, 'DELETE FROM api_passkey_ceremonies WHERE ' . $where, $params)->rowCount() !== 1) {
            return null;
        }
        $owner = $this->owner($db, (int) $pending['user_id']);
        return $owner === null || (int) $owner['account_version'] !== (int) $pending['account_version'] ? null : $pending + $owner;
    }

    private function verifier(PDO $db, string $digest, ?Closure $register = null): WebAuthnService
    {
        $challenges = new PdoChallengeStorage($db, $this->tenant(), $this->rp());
        $challenges->purgeExpired();
        $credentials = $this->credentials($db);
        return new WebAuthnService(
            new RelyingParty($this->rp(), $this->config->getString('passkeys.rp_name') ?? ''),
            $register === null ? $credentials : new ApiPasskeyCredentials($credentials, $register),
            $challenges,
            challengeTtl: self::TTL,
            allowedOrigins: [$this->origin() ?? throw new RuntimeException('Invalid origin.')],
            challengeContext: 'starter.api.passkeys:' . $digest
        );
    }

    private function credentials(PDO $db): PdoCredentialRepository
    {
        return new PdoCredentialRepository($db, $this->tenant(), $this->rp());
    }

    private function db(): PDO
    {
        $db = $this->connection->pdo();
        $driver = $db->getAttribute(PDO::ATTR_DRIVER_NAME);
        if (!in_array($driver, ['sqlite', 'mysql'], true) || $db->inTransaction()
            || ($driver === 'sqlite' && !self::foreignKeysEnabled($db, 'PRAGMA foreign_keys'))
            || ($driver === 'mysql' && !self::foreignKeysEnabled($db, 'SELECT @@session.foreign_key_checks'))) {
            throw new RuntimeException('Passkeys require an independent transaction and foreign key checks.');
        }
        return $db;
    }

    private static function foreignKeysEnabled(PDO $db, string $sql): bool
    {
        $statement = $db->query($sql);
        return $statement !== false && (int) $statement->fetchColumn() === 1;
    }

    private function loopbackFixture(string $origin, string $rp): bool
    {
        return $rp === 'localhost' && $this->config->getString('app.env') === 'testing'
            && preg_match('/\Ahttps:\/\/localhost:[1-9][0-9]{0,4}\z/', $origin) === 1;
    }

    private function rp(): string
    {
        return (string) parse_url($this->config->getString('passkeys.origin') ?? '', PHP_URL_HOST);
    }
    private function tenant(): string
    {
        return $this->config->getString('passkeys.tenant_id') ?? '';
    }
    private static function digest(string $ticket): string
    {
        return hash('sha256', $ticket);
    }

    /** @return CredentialSummary */
    private static function summary(PublicKeyCredentialSource $source): array
    {
        return ['id' => base64_encode($source->credentialId), 'created_at' => $source->createdAt];
    }

    /** @param list<int|string|null> $params */
    private static function query(PDO $db, string $sql, array $params): PDOStatement
    {
        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }
}
