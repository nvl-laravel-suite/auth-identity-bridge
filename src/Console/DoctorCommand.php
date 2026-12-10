<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Console;

use IdentityPlatform\Laravel\Concerns\HasIdentity;
use IdentityPlatform\Laravel\IdentityClient;
use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Throwable;

/**
 * Verify local Identity Platform bridge readiness (configuration, ext-sodium,
 * User model/columns, and mounted OIDC/webhook routes).
 */
final class DoctorCommand extends Command
{
    protected $signature = 'nvl:auth-identity-bridge:doctor
        {--strict : Fail on warnings in addition to errors}
        {--format=text : Output format (text or json)}';

    protected $description = 'Inspect Identity Platform bridge configuration, schema columns, and mounted routes';

    public function handle(IdentityClient $client, IdentityUserSync $sync): int
    {
        /** @var list<array{check: string, status: 'ok'|'warning'|'error', detail: string}> $checks */
        $checks = [];

        $checks[] = [
            'check' => 'ext-sodium',
            'status' => extension_loaded('sodium') ? 'ok' : 'error',
            'detail' => extension_loaded('sodium')
                ? 'PHP sodium extension is available for Ed25519 JWKS verification.'
                : 'PHP ext-sodium is required for Ed25519 JWT verification.',
        ];

        $enabled = (bool) config('identity.enabled', false);
        $origin = $client->origin();
        $consumer = $client->consumer();

        $checks[] = [
            'check' => 'configuration',
            'status' => ! $enabled
                ? 'warning'
                : ($origin !== '' && $consumer['client_id'] !== '' && $consumer['client_secret'] !== '' ? 'ok' : 'error'),
            'detail' => ! $enabled
                ? 'identity.enabled is false (bridge inactive).'
                : ($origin !== '' && $consumer['client_id'] !== '' && $consumer['client_secret'] !== ''
                    ? "Enabled for origin [{$origin}] and client [{$consumer['client_id']}]."
                    : 'Missing identity.origin, identity.client_id, or identity.client_secret.'),
        ];

        $tableConfigured = config('identity.users_table', 'users');
        $usersTable = is_string($tableConfigured) && $tableConfigured !== '' ? $tableConfigured : 'users';
        $requiredColumns = [
            'identity_subject',
            'identity_roles',
            'identity_permissions',
            'identity_organization_id',
            'identity_synced_at',
        ];
        $missingColumns = Schema::hasTable($usersTable)
            ? array_values(array_filter(
                $requiredColumns,
                static fn (string $column): bool => ! Schema::hasColumn($usersTable, $column),
            ))
            : $requiredColumns;

        $checks[] = [
            'check' => 'users_schema',
            'status' => $missingColumns === [] ? 'ok' : 'error',
            'detail' => $missingColumns === []
                ? "All 5 identity_* columns exist on [{$usersTable}]."
                : 'Missing columns on ['.$usersTable.']: '.implode(', ', $missingColumns).'.',
        ];

        try {
            $modelClass = $sync->userModelClass();
            $usesTrait = in_array(HasIdentity::class, class_uses_recursive($modelClass), true);
            $checks[] = [
                'check' => 'user_model',
                'status' => $usesTrait ? 'ok' : 'warning',
                'detail' => $usesTrait
                    ? "User model [{$modelClass}] uses HasIdentity."
                    : "User model [{$modelClass}] is valid but does not use HasIdentity.",
            ];
        } catch (Throwable $e) {
            $checks[] = [
                'check' => 'user_model',
                'status' => 'error',
                'detail' => $e->getMessage(),
            ];
        }

        $expectedRoutes = ['identity.redirect', 'identity.callback', 'identity.signed-out'];
        $missingRoutes = array_values(array_filter(
            $expectedRoutes,
            static fn (string $name): bool => ! Route::has($name),
        ));

        $checks[] = [
            'check' => 'routes',
            'status' => $missingRoutes === [] ? 'ok' : 'warning',
            'detail' => $missingRoutes === []
                ? 'Core OIDC routes (redirect, callback, signed-out) are mounted.'
                : 'Unmounted OIDC routes: '.implode(', ', $missingRoutes).'. Mount via IdentityRoutes::oidc().',
        ];

        $hasError = false;
        $hasWarning = false;
        foreach ($checks as $check) {
            if ($check['status'] === 'error') {
                $hasError = true;
            } elseif ($check['status'] === 'warning') {
                $hasWarning = true;
            }
        }

        $strict = (bool) $this->option('strict');
        $passed = ! $hasError && (! $strict || ! $hasWarning);
        $format = $this->option('format');

        if ($format === 'json') {
            $this->line(json_encode([
                'ok' => $passed,
                'strict' => $strict,
                'checks' => $checks,
            ], JSON_THROW_ON_ERROR));
        } else {
            foreach ($checks as $check) {
                $label = strtoupper($check['status']);
                $this->line("[{$label}] {$check['check']}: {$check['detail']}");
            }
        }

        return $passed ? self::SUCCESS : self::FAILURE;
    }
}
