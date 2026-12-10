<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Providers;

use IdentityPlatform\Laravel\Console\DoctorCommand;
use IdentityPlatform\Laravel\Console\ImportIdentityUsersCommand;
use IdentityPlatform\Laravel\Console\SyncIdentityPermissionsCommand;
use IdentityPlatform\Laravel\Console\SyncIdentityUsersCommand;
use IdentityPlatform\Laravel\Events\IdentityEventReceived;
use IdentityPlatform\Laravel\Http\Middleware\RequireIdentityAdmin;
use IdentityPlatform\Laravel\Http\Middleware\RequireIdentityPermission;
use IdentityPlatform\Laravel\Http\Middleware\RequireIdentityRole;
use IdentityPlatform\Laravel\Http\Middleware\RequireIdentityStaff;
use IdentityPlatform\Laravel\Http\Middleware\VerifyIdentityServiceToken;
use IdentityPlatform\Laravel\IdentityAccess;
use IdentityPlatform\Laravel\IdentityClient;
use IdentityPlatform\Laravel\IdentityPermissionCatalog;
use IdentityPlatform\Laravel\IdentityServiceAuth;
use IdentityPlatform\Laravel\IdentityUserSync;
use IdentityPlatform\Laravel\Listeners\HandleIdentityWebhookSync;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\ServiceProvider;

/**
 * Self-contained Laravel service provider for Identity Platform integration.
 *
 * Registers:
 * - Config merge (`config/identity.php`) and publish tags (`identity-config`,
 *   `nvl-auth-identity-bridge-config`, `nvl-auth-identity-bridge-migrations`,
 *   `nvl-auth-identity-bridge-skills`)
 * - Singletons: `IdentityClient`, `IdentityAccess`, `IdentityUserSync`,
 *   `IdentityServiceAuth`, `IdentityPermissionCatalog`
 * - Middleware aliases: `identity.staff`, `identity.admin`, `identity.role`,
 *   `identity.permission`, `identity.service`
 * - Native `Http::identityService('service', [...])` M2M macro
 * - Built-in webhook sync listener (`HandleIdentityWebhookSync`)
 * - Artisan commands: `identity:sync`, `identity:import`, `identity:sync-permissions`, `nvl:auth-identity-bridge:doctor`
 */
final class AuthIdentityBridgeServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../../config/identity.php', 'identity');

        $this->app->singleton(IdentityClient::class);
        $this->app->singleton(IdentityAccess::class);
        $this->app->singleton(IdentityUserSync::class);
        $this->app->singleton(IdentityServiceAuth::class);
        $this->app->singleton(IdentityPermissionCatalog::class);
    }

    public function boot(Router $router): void
    {
        $router->aliasMiddleware('identity.staff', RequireIdentityStaff::class);
        $router->aliasMiddleware('identity.admin', RequireIdentityAdmin::class);
        $router->aliasMiddleware('identity.role', RequireIdentityRole::class);
        $router->aliasMiddleware('identity.permission', RequireIdentityPermission::class);
        $router->aliasMiddleware('identity.service', VerifyIdentityServiceToken::class);

        Http::macro('identityService', function (string $service, array $scopes = []): PendingRequest {
            /** @var list<string> $scopeList */
            $scopeList = array_values(array_filter($scopes, 'is_string'));

            return app(IdentityServiceAuth::class)->http($service, $scopeList);
        });

        Event::listen(IdentityEventReceived::class, HandleIdentityWebhookSync::class);

        if ($this->app->runningInConsole()) {
            if ((bool) config('identity.migrations.enabled', true)) {
                $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
            }

            $this->commands([
                DoctorCommand::class,
                SyncIdentityUsersCommand::class,
                ImportIdentityUsersCommand::class,
                SyncIdentityPermissionsCommand::class,
            ]);

            $this->publishes([
                __DIR__.'/../../config/identity.php' => config_path('identity.php'),
            ], ['nvl-auth-identity-bridge-config', 'identity-config']);

            $this->publishesMigrations([
                __DIR__.'/../../database/migrations' => database_path('migrations'),
            ], 'nvl-auth-identity-bridge-migrations');

            $this->publishes([
                __DIR__.'/../../resources/boost/skills' => base_path('.agents/skills'),
            ], 'nvl-auth-identity-bridge-skills');
        }
    }
}
