<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Controller\Api\AuthController;
use App\Controller\Api\TotpEnrollmentController;
use App\Service\TotpEnrollment;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\Key;
use App\Repository\UserRepository;
use App\Service\UserService;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\Uri;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\InMemoryTokenStorage;
use MonkeysLegion\Auth\RateLimit\InMemoryRateLimiter;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Auth\DatabaseUserProvider;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\Middleware\CorsMiddleware;
use MonkeysLegion\Http\Middleware\SessionCsrfMiddleware;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Router\ControllerScanner;
use MonkeysLegion\Router\RouteCollection;
use MonkeysLegion\Router\Router;
use MonkeysLegion\Session\Drivers\FileDriver;
use MonkeysLegion\Session\Middleware\SessionMiddleware;
use MonkeysLegion\Session\SessionManager;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\NullLogger;
use Tests\Support\JsonResponse;
use Tests\Support\TestDatabase;

final class AuthPipelineTest extends TestCase
{
    /** @return array<string, array{bool}> */
    public static function accountModes(): array
    {
        return ['password only' => [false], 'enrolled TOTP' => [true]];
    }

    #[DataProvider('accountModes')]
    public function testRouterAndSessionCsrfWrapTheTokenLifecycle(bool $enrolled): void
    {
        if (!defined(JwtService::class . '::TYPE_ACCESS') || !class_exists(SessionCsrfMiddleware::class)
            || !in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('Requires the local Phase 3 candidate packages and PDO SQLite.');
        }
        $dir = sys_get_temp_dir() . '/ml-api-session-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($dir, 0700));
        try {
            $db = new PDO('sqlite::memory:');
            $db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, name TEXT, password_hash TEXT, token_version INTEGER, two_factor_secret TEXT, remember_token TEXT)');
            $db->exec((string) file_get_contents(dirname(__DIR__, 2) . '/database/migrations/totp-enrollment.sql'));
            $password = 'Fixture-' . bin2hex(random_bytes(10));
            $totp = new TotpProvider();
            $secret = $enrolled ? $totp->generateSecret() : null;
            $db->prepare('INSERT INTO users VALUES (1, ?, ?, ?, 1, ?, NULL)')->execute([
                'member@example.test', 'Member', password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]), $secret,
            ]);
            $connection = $this->createStub(ConnectionInterface::class);
            $connection->method('pdo')->willReturn($db);
            $users = $this->createStub(UserRepository::class);
            $state = new InMemoryTokenStorage();
            $auth = new AuthService(
                users: new DatabaseUserProvider($connection, passwordColumn: 'password_hash'),
                hasher: new PasswordHasher(algorithm: PASSWORD_BCRYPT, bcryptCost: 4),
                jwt: new JwtService(bin2hex(random_bytes(32))),
                tokenStorage: $state,
                rateLimiter: new InMemoryRateLimiter(),
                twoFactor: $totp,
                challengeReplayStore: $state,
                totpReplayStore: $state,
            );
            $router = new Router(new RouteCollection());
            $encrypter = new Encrypter(Key::fromRaw(random_bytes(32)));
            $container = new Container([
                ConnectionInterface::class => $connection,
                Encrypter::class => $encrypter,
                TotpEnrollmentController::class => new TotpEnrollmentController($auth, new TotpEnrollment(
                    $connection,
                    new PasswordHasher(algorithm: PASSWORD_BCRYPT, bcryptCost: 4),
                    $totp,
                    $encrypter,
                ), new InMemoryRateLimiter(), $state),
                AuthController::class => new AuthController($users, new UserService(
                    $users,
                    $this->createStub(EventDispatcherInterface::class),
                    new NullLogger(),
                ), $auth),
            ]);
            Container::setInstance($container);
            $router->setContainer($container);
            $router->registerMiddleware('cors', new CorsMiddleware());
            (new ControllerScanner($router))->scan(dirname(__DIR__, 2) . '/app/Controller');
            // Test-only endpoint: expose the session synchronizer token to the fixture client.
            $router->get('/fixture-csrf', static function (ServerRequestInterface $request): Response {
                $session = $request->getAttribute('session');
                self::assertInstanceOf(SessionManager::class, $session);
                return Response::json(['token' => $session->token()]);
            });
            $endpoint = new readonly class ($router) implements RequestHandlerInterface {
                public function __construct(private Router $router)
                {
                }
                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->router->dispatch($request);
                }
            };
            $send = static function (ServerRequestInterface $request) use ($dir, $endpoint): ResponseInterface {
                $session = new SessionManager(new FileDriver($dir));
                return new MiddlewareDispatcher([
                    new SessionMiddleware($session),
                    new SessionCsrfMiddleware(
                        sessionToken: static fn (): ?string => $session->isStarted() ? $session->token() : null,
                        origin: 'https://app.example.test',
                    ),
                ], $endpoint)->handle($request);
            };
            $request = static fn (string $path, string $method = 'POST'): ServerRequest => new ServerRequest(
                uri: new Uri('https://app.example.test' . $path),
                method: $method,
            );
            $initial = $send($request('/fixture-csrf', 'GET'));
            self::assertSame(200, $initial->getStatusCode());
            if (preg_match('/^ml_session=([a-f0-9]{40});/', $initial->getHeaderLine('Set-Cookie'), $cookie) !== 1) {
                self::fail('Expected the fixture response to set a session cookie.');
            }
            $csrf = JsonResponse::stringField(JsonResponse::decode($initial), 'token');
            $post = static fn (string $action, array $body): ServerRequest => $request('/api/v2/auth/' . $action)
                ->withParsedBody($body)->withCookieParams(['ml_session' => $cookie[1]])
                ->withHeader('Origin', 'https://app.example.test')->withHeader('X-CSRF-Token', $csrf);
            $login = $post('login', ['email' => 'member@example.test', 'password' => $password]);
            self::assertSame(419, $send($login->withoutHeader('X-CSRF-Token'))->getStatusCode());
            self::assertSame(419, $send($login->withHeader('Origin', 'https://other.example.test'))->getStatusCode());
            $success = $send($login);
            if ($secret !== null) {
                self::assertSame(202, $success->getStatusCode());
                $challenge = JsonResponse::data($success);
                self::assertArrayHasKey('requires_2fa', $challenge);
                self::assertTrue($challenge['requires_2fa']);
                self::assertArrayNotHasKey('tokens', $challenge);
                // Generate an authenticator code for this isolated fixture account.
                $code = (new \ReflectionMethod($totp, 'generateCode'))->invoke($totp, $secret, intdiv(time(), 30));
                $confirmation = $post('two-factor', ['challenge_token' => JsonResponse::stringField($challenge, 'challenge_token'), 'code' => $code]);
                self::assertSame(419, $send($confirmation->withoutHeader('X-CSRF-Token'))->getStatusCode());
                $success = $send($confirmation);
            }
            self::assertSame(200, $success->getStatusCode());
            self::assertSame('private, no-store', $success->getHeaderLine('Cache-Control'));
            $pair = JsonResponse::tokens($success);
            if (!$enrolled) {
                $begin = $post('two-factor/enrollment/begin', ['password' => $password]);
                self::assertSame(401, $send($begin)->getStatusCode());
                $bearer = 'Bearer ' . $pair['access_token'];
                $setup = $send($begin->withHeader('Authorization', $bearer));
                self::assertSame(200, $setup->getStatusCode());
                self::assertNull(TestDatabase::query($db, 'SELECT two_factor_secret FROM users')->fetchColumn());
                $data = JsonResponse::data($setup);
                $provisioningUri = JsonResponse::stringField($data, 'provisioning_uri');
                parse_str((string) parse_url($provisioningUri, PHP_URL_QUERY), $query);
                $code = (new \ReflectionMethod($totp, 'generateCode'))->invoke($totp, $query['secret'], intdiv(time(), 30));
                $finish = $post('two-factor/enrollment/confirm', ['setup_token' => JsonResponse::stringField($data, 'setup_token'), 'code' => $code])
                    ->withHeader('Authorization', $bearer);
                $db->exec('UPDATE auth_totp_enrollments SET expires_at = 1');
                self::assertSame(422, $send($finish)->getStatusCode());
                self::assertNull(TestDatabase::query($db, 'SELECT two_factor_secret FROM users')->fetchColumn());
                $db->exec('UPDATE auth_totp_enrollments SET expires_at = ' . (time() + 60));
                $finished = $send($finish);
                self::assertSame(200, $finished->getStatusCode());
                $codes = JsonResponse::arrayField(JsonResponse::data($finished), 'recovery_codes');
                self::assertCount(8, $codes);
                $storedSecret = TestDatabase::stringColumn($db, 'SELECT two_factor_secret FROM users');
                self::assertStringStartsWith('enc:v1:', $storedSecret);
                self::assertSame(401, $send($finish)->getStatusCode());
                self::assertSame(401, $send($post('refresh', ['refresh_token' => $pair['refresh_token']]))->getStatusCode());
                $signIn = static function () use ($send, $login, $post, $codes): ResponseInterface {
                    $response = $send($login);
                    self::assertSame(202, $response->getStatusCode());
                    $challenge = JsonResponse::stringField(JsonResponse::data($response), 'challenge_token');
                    return $send($post('two-factor', ['challenge_token' => $challenge, 'code' => JsonResponse::stringField($codes, 0)]));
                };
                $recovered = $signIn();
                self::assertSame(200, $recovered->getStatusCode());
                self::assertSame(7, (int) TestDatabase::query($db, 'SELECT COUNT(*) FROM auth_totp_recovery_codes')->fetchColumn());
                self::assertSame(401, $signIn()->getStatusCode());
                $pair = JsonResponse::tokens($recovered);
                $step = intdiv(time(), 30);
                $generator = new \ReflectionMethod($totp, 'generateCode');
                $freshCode = $generator->invoke($totp, $query['secret'], $step);
                self::assertIsString($freshCode);
                $manage = static fn (string $operation, string $access, string $proof, string $currentPassword): ServerRequest =>
                    $post('two-factor/enrollment/' . $operation, ['password' => $currentPassword, 'code' => $proof])
                        ->withHeader('Authorization', 'Bearer ' . $access);
                $regenerate = $manage('recovery-codes', $pair['access_token'], $freshCode, $password);
                self::assertSame(419, $send($regenerate->withoutHeader('X-CSRF-Token'))->getStatusCode());
                self::assertSame(422, $send($manage('recovery-codes', $pair['access_token'], $freshCode, 'incorrect'))->getStatusCode());
                $replacement = $send($regenerate);
                self::assertSame(200, $replacement->getStatusCode());
                $newCodes = JsonResponse::arrayField(JsonResponse::data($replacement), 'recovery_codes');
                self::assertCount(8, $newCodes);
                self::assertSame(401, $send($regenerate)->getStatusCode());

                $recoverWith = static function (string $recovery) use ($send, $login, $post): ResponseInterface {
                    $response = $send($login);
                    self::assertSame(202, $response->getStatusCode());
                    $challenge = JsonResponse::stringField(JsonResponse::data($response), 'challenge_token');
                    return $send($post('two-factor', ['challenge_token' => $challenge, 'code' => $recovery]));
                };
                self::assertSame(401, $recoverWith(JsonResponse::stringField($codes, 1))->getStatusCode());
                $newLogin = $recoverWith(JsonResponse::stringField($newCodes, 0));
                self::assertSame(200, $newLogin->getStatusCode());
                $activeTokens = JsonResponse::arrayField(JsonResponse::data($newLogin), 'tokens');
                $active = JsonResponse::stringField($activeTokens, 'access_token');
                self::assertSame(422, $send($manage('disable', $active, $freshCode, $password))->getStatusCode());
                $nextCode = $generator->invoke($totp, $query['secret'], $step + 1);
                self::assertIsString($nextCode);
                self::assertSame(204, $send($manage('disable', $active, $nextCode, $password))->getStatusCode());
                self::assertNull(TestDatabase::query($db, 'SELECT two_factor_secret FROM users')->fetchColumn());
                self::assertSame(0, (int) TestDatabase::query($db, 'SELECT COUNT(*) FROM auth_totp_recovery_codes')->fetchColumn());
                $passwordLogin = $send($login);
                self::assertSame(200, $passwordLogin->getStatusCode());
                $pair = JsonResponse::tokens($passwordLogin);
            }
            $refresh = $send($post('refresh', ['refresh_token' => $pair['refresh_token']]));
            self::assertSame(200, $refresh->getStatusCode());
            $rotated = JsonResponse::tokens($refresh);
            self::assertSame(204, $send($post('logout', [])->withHeader('Authorization', 'Bearer ' . $rotated['access_token']))->getStatusCode());
            self::assertSame(401, $send($post('refresh', ['refresh_token' => $rotated['refresh_token']]))->getStatusCode());
        } finally {
            foreach (new \FilesystemIterator($dir) as $file) {
                self::assertInstanceOf(\SplFileInfo::class, $file);
                unlink($file->getPathname());
            }
            rmdir($dir);
        }
    }
}
