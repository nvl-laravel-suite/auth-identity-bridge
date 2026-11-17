<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests;

use Illuminate\Support\Facades\Schema;

/**
 * Runs a persistence test on the engine the package gate selects instead of the default in-memory SQLite fixture.
 *
 * The PostgreSQL gate exports DB_CONNECTION=pgsql with an isolated DB_DATABASE; every other run keeps SQLite.
 */
trait UsesSelectedDatabase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        if ($this->selectedDatabaseDriver() === 'pgsql') {
            $app['config']->set('database.default', 'pgsql');
        }
    }

    /** Prove the engine actually executing the test before any assertion relies on it. */
    protected function setUpUsesSelectedDatabase(): void
    {
        $this->assertSame($this->selectedDatabaseDriver(), $this->app['db']->connection()->getDriverName(), 'The persistence test must execute on the selected database engine.');
    }

    protected function tearDownUsesSelectedDatabase(): void
    {
        foreach ($this->selectedDatabaseFixtureTables() as $table) {
            Schema::dropIfExists($table);
        }
    }

    /** @return list<string> Tables a test creates outside the package migrations, dropped after it on a persistent engine. */
    protected function selectedDatabaseFixtureTables(): array
    {
        return [];
    }

    private function selectedDatabaseDriver(): string
    {
        return getenv('DB_CONNECTION') === 'pgsql' ? 'pgsql' : 'sqlite';
    }
}
