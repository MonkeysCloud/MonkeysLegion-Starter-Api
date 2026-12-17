<?php

declare(strict_types=1);

namespace Tests\Unit\Service;

use App\Service\StarterAccountService;
use Laminas\Diactoros\ServerRequest;
use MonkeysLegion\Auth\Guard\SessionGuard;
use MonkeysLegion\Auth\Storage\InMemorySession;
use MonkeysLegion\Framework\Auth\DatabaseUserProvider;
use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use PDO;
use PHPUnit\Framework\TestCase;

final class StarterAccountServiceTest extends TestCase
{
    public function testChangedEmailCannotBeVerifiedWithAnEarlierCredential(): void
    {
        [$db, $service] = $this->fixture();
        $old = $service->issue(AccountAction::VerifyEmail, 1);
        self::assertIsString($old);
        $db->exec("UPDATE users SET email = 'changed@example.test', token_version = 2 WHERE id = 1");
        self::assertFalse($service->verifyEmail($old));
        self::assertNull($db->query('SELECT email_verified_at FROM users')->fetchColumn());
        $current = $service->issue(AccountAction::VerifyEmail, 1);
        self::assertIsString($current);
        self::assertTrue($service->verifyEmail($current));
        self::assertNull($service->issue(AccountAction::VerifyEmail, 1));
    }

    public function testPasswordResetChangesHashAndInvalidatesOtherCredentialsForThatVersion(): void
    {
        [$db, $service] = $this->fixture();
        $one = $service->issue(AccountAction::ResetPassword, 1);
        $two = $service->issue(AccountAction::ResetPassword, 1);
        self::assertIsString($one);
        self::assertIsString($two);
        $password = 'Fixture-' . bin2hex(random_bytes(12)) . '!';
        self::assertTrue($service->resetPassword($one, $password));
        self::assertFalse($service->resetPassword($two, 'Ignored-' . bin2hex(random_bytes(12)) . '!'));
        self::assertTrue(password_verify($password, (string) $db->query('SELECT password_hash FROM users')->fetchColumn()));
        self::assertSame(2, (int) $db->query('SELECT token_version FROM users')->fetchColumn());
        self::assertNull($db->query('SELECT remember_token FROM users')->fetchColumn());
    }

    public function testResetInvalidatesExistingSessionAndRememberCookieAtTheGuard(): void
    {
        [$db, $service] = $this->fixture();
        if (!method_exists(SessionGuard::class, 'reset')) {
            self::markTestSkipped('Requires the local resettable SessionGuard.');
        }
        $connection = $this->createStub(ConnectionInterface::class);
        $connection->method('pdo')->willReturn($db);
        $users = new DatabaseUserProvider($connection);
        $session = new InMemorySession();
        $guard = new SessionGuard($session, $users);
        $user = $users->findById(1);
        self::assertNotNull($user);
        $guard->login($user, true);
        $remember = $guard->pullRememberCookieValue();
        self::assertIsString($remember);
        self::assertNotSame('', $remember);
        $guard->reset();
        self::assertNotNull($guard->authenticate(new ServerRequest()));

        $token = $service->issue(AccountAction::ResetPassword, 1);
        self::assertIsString($token);
        self::assertTrue($service->resetPassword($token, 'Fixture-' . bin2hex(random_bytes(12)) . '!'));
        $guard->reset();
        self::assertNull($guard->authenticate(new ServerRequest()->withCookieParams(['_ml_remember' => $remember])));
        self::assertFalse($session->has('_ml_auth_id'));
    }

    /** @return array{PDO, StarterAccountService} */
    private function fixture(): array
    {
        if (!class_exists(AccountAction::class) || !in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('The Phase 3 Auth candidate and PDO SQLite are required.');
        }
        $db = new PDO('sqlite::memory:');
        $db->exec('CREATE TABLE auth_account_actions (digest TEXT PRIMARY KEY, purpose TEXT, subject TEXT, expires_at INT)');
        $db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, token_version INT, email_verified_at TEXT, password_hash TEXT, remember_token TEXT, updated_at TEXT)');
        $db->exec("INSERT INTO users (id, email, token_version, remember_token, password_hash, updated_at) VALUES (1, 'original@example.test', 1, 'stored-fixture-digest', 'initial-hash', '2026-12-16 00:00:00')");
        $connection = $this->createStub(ConnectionInterface::class);
        $connection->method('pdo')->willReturn($db);
        return [$db, new StarterAccountService($connection, new PasswordHasher(algorithm: PASSWORD_BCRYPT, bcryptCost: 4))];
    }
}
