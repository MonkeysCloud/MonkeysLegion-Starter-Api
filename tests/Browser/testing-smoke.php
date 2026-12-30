<?php

declare(strict_types=1);

use MonkeysLegion\Testing\Browser\Browser;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

if (!isset($argv[1], $argv[2])) {
    throw new InvalidArgumentException('Usage: php testing-smoke.php <origin> <node-project>');
}
[, $origin, $nodeProject] = $argv;
(new Browser($origin, stepTimeoutMs: 10_000, nodeProject: $nodeProject))
    ->visit('/')
    ->assertSee("You're ready to build.")
    ->visit('/#welcome')
    ->waitForVisible('.welcome-hero')
    ->run();

echo "Testing browser smoke: API welcome page and fragment navigation passed.\n";
