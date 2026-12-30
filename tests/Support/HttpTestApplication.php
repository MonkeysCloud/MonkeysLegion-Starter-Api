<?php

declare(strict_types=1);

namespace Tests\Support;

use MonkeysLegion\Framework\Application;

final class HttpTestApplication
{
    /** Use in an isolated PHPUnit process: framework boot sets global config and DI state. */
    public static function create(): Application
    {
        $basePath = dirname(__DIR__, 2);
        if (!defined('ML_BASE_PATH')) {
            define('ML_BASE_PATH', $basePath);
        }

        putenv('APP_ENV=testing');
        $_ENV['APP_ENV'] = 'testing';
        $_ENV['APP_DEBUG'] = 'false';
        $_ENV['SESSION_DRIVER'] = 'file';
        $_ENV['QUEUE_DEFAULT'] = 'null';
        // The real HTTP auth provider initializes JWT even for anonymous requests.
        $_ENV['JWT_SECRET'] = bin2hex(random_bytes(32));

        return Application::createWorker(basePath: $basePath);
    }
}
