<?php

declare(strict_types=1);

/**
 * Optional Pest configuration examples. This starter uses PHPUnit by default;
 * do not use this file as PHPUnit's bootstrap.
 *
 * In a project that installs Pest, configure a base test case and concerns for
 * the relevant Pest tests. For example, for tests in tests/PestFeature:
 *
 *   pest()->extend(\MonkeysLegion\Testing\TestCase::class)
 *       ->use(\MonkeysLegion\Testing\Concerns\FakesServices::class)
 *       ->in('PestFeature');
 *
 * Call the concern methods from a Pest test closure or hook, where $this is
 * the test case: $this->fakeQueue(), $this->fakeMail(), $this->fakeEvents().
 *
 * Sample architecture checks for a Pest test file:
 *
 *   arch('application code uses strict types')->expect('App\\')->toUseStrictTypes();
 *   arch('controllers are final')->expect('App\\Controller\\')->toBeFinal();
 *
 * The PHPUnit homepage smoke tests already live in tests/Feature/HomePageTest.php.
 */
