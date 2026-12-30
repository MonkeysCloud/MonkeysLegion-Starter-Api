<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Controller\Api\AccountDeletionController;
use App\Service\AccountDeletion;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\Key;
use MonkeysLegion\Framework\Auth\DatabaseUserProvider;
use Laminas\Diactoros\ServerRequest;
use PDO;
use PHPUnit\Framework\TestCase;
use MonkeysLegion\Auth\RateLimit\InMemoryRateLimiter;
use MonkeysLegion\Auth\Storage\InMemoryTokenStorage;
use Tests\Support\TestDatabase;

final class AccountDeletionTest extends TestCase
{
    public function testDeletesOnlyAuthenticatedOwnerWithPasswordAndFreshTotp(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password_hash TEXT, token_version INT, email_verified_at TEXT, two_factor_secret TEXT)');
        $root = dirname(__DIR__, 2);
        foreach (['database/migrations/totp-enrollment.sql', 'vendor/monkeyscloud/monkeyslegion-auth/migrations/account-actions.sql'] as $migration) {
            $db->exec((string) file_get_contents($root . '/' . $migration));
        }
        $totp = new TotpProvider();
        $secret = $totp->generateSecret();
        $passwords = new PasswordHasher(algorithm: PASSWORD_BCRYPT, bcryptCost: 4);
        $hash = $passwords->hashWithoutPolicy('fixture-password');
        $insert = $db->prepare('INSERT INTO users VALUES (?, ?, ?, 1, NULL, ?)');
        $insert->execute([1, 'member@example.test', $hash, $secret]);
        $insert->execute([2, 'other@example.test', $hash, null]);
        $db->exec("INSERT INTO auth_totp_recovery_codes VALUES (1,'one'),(2,'two')");
        $db->exec("INSERT INTO auth_account_actions VALUES ('a','reset_password','signed-reset:1:1:fixture',3000000000),('b','verify_email','2:1:fixture',3000000000)");
        $connection = $this->createStub(ConnectionInterface::class);
        $connection->method('pdo')->willReturn($db);
        $state = new InMemoryTokenStorage();
        $jwt = new JwtService(bin2hex(random_bytes(32)));
        $auth = new AuthService(new DatabaseUserProvider($connection, passwordColumn: 'password_hash'), $passwords, $jwt);
        $deletion = new AccountDeletion($connection, $passwords, $totp, new Encrypter(Key::fromRaw(random_bytes(32))), $state);
        $controller = new AccountDeletionController($auth, $deletion, new InMemoryRateLimiter());
        $body = ['confirm' => 'delete', 'password' => 'fixture-password', 'id' => 2];
        $request = new ServerRequest()->withParsedBody($body);
        self::assertSame(401, $controller->submit($request)->getStatusCode());
        $request = $request->withHeader('Authorization', 'Bearer ' . $jwt->issueAccessToken(['sub' => 1, 'ver' => 1]));
        self::assertSame(422, $controller->submit($request)->getStatusCode());
        self::assertSame(422, $controller->submit($request->withParsedBody(['password' => 'wrong'] + $body))->getStatusCode());
        $body['code'] = (new \ReflectionMethod($totp, 'generateCode'))->invoke($totp, $secret, intdiv(time(), 30));
        self::assertSame(204, $controller->submit($request->withParsedBody($body))->getStatusCode());
        self::assertNull($auth->getUserFromToken($jwt->issueAccessToken(['sub' => 1, 'ver' => 1])));
        self::assertSame([2], TestDatabase::query($db, 'SELECT id FROM users')->fetchAll(PDO::FETCH_COLUMN));
        self::assertSame([2], TestDatabase::query($db, 'SELECT user_id FROM auth_totp_recovery_codes')->fetchAll(PDO::FETCH_COLUMN));
        self::assertSame(['b'], TestDatabase::query($db, 'SELECT digest FROM auth_account_actions')->fetchAll(PDO::FETCH_COLUMN));
    }
}
