<?php

declare(strict_types=1);

namespace App\Service;

use Closure;
use MonkeysLegion\WebAuthn\Contract\VerifierCredentialRepositoryInterface;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\StoredCredential;
use MonkeysLegion\WebAuthn\Storage\PdoCredentialRepository;

/** Only the enrollment INSERT is delegated to the account transaction. */
final readonly class ApiPasskeyCredentials implements VerifierCredentialRepositoryInterface
{
    public function __construct(private PdoCredentialRepository $inner, private Closure $insert)
    {
    }

    public function requireAutocommit(): void
    {
        $this->inner->requireAutocommit();
    }
    public function tenantId(): string
    {
        return $this->inner->tenantId();
    }
    public function rpId(): string
    {
        return $this->inner->rpId();
    }
    public function findById(string $credentialId): ?StoredCredential
    {
        return $this->inner->findById($credentialId);
    }
    public function findByUserHandle(string $userHandle): array
    {
        return $this->inner->findByUserHandle($userHandle);
    }
    public function register(PublicKeyCredentialSource $source): void
    {
        ($this->insert)($source);
    }
    public function compareAndSwapSignCount(string $credentialId, string $expectedRevision, int $newSignCount): bool
    {
        return $this->inner->compareAndSwapSignCount($credentialId, $expectedRevision, $newSignCount);
    }
    public function deleteForUser(string $credentialId, string $userHandle): bool
    {
        return $this->inner->deleteForUser($credentialId, $userHandle);
    }
}
