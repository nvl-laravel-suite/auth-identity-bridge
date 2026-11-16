<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests\Postgres;

/**
 * Names the PostgreSQL hosts the qualification may use: loopback always, and the Dagger-bound
 * `database` service only when the package runner marks the process NVL_TEST_SERVICE_PROFILE=dagger.
 * This mirrors Core's TestServiceHosts locally because this package does not require nvl/core.
 */
final class QualificationHost
{
    /** Whether the qualification may connect to this PostgreSQL host. */
    public static function admits(mixed $host): bool
    {
        return in_array($host, ['127.0.0.1', 'localhost'], true)
            || (getenv('NVL_TEST_SERVICE_PROFILE') === 'dagger' && $host === 'database');
    }
}
