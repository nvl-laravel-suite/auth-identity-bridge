<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests;

use IdentityPlatform\Laravel\Providers\AuthIdentityBridgeServiceProvider;
use IdentityPlatform\Laravel\Routes\IdentityRoutes;
use IdentityPlatform\Laravel\Tests\Fixtures\TestUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    /** @return list<class-string> */
    protected function getPackageProviders($app): array
    {
        return [
            AuthIdentityBridgeServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('app.url', 'https://cp.example.test');
        $app['config']->set('auth.providers.users.model', TestUser::class);
        $app['config']->set('database.default', 'sqlite');
        $app['config']->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');

        $app['config']->set('identity', array_replace_recursive(
            require __DIR__.'/../config/identity.php',
            [
                'enabled' => true,
                'origin' => 'https://accounts.example.test',
                'application_id' => 'app-cp-1',
                'client_id' => 'client-cp-1',
                'client_secret' => 'secret-cp-1',
                'redirect_uri' => 'https://cp.example.test/auth/callback',
                'logout_redirect_uri' => 'https://cp.example.test/signed-out',
                'post_login_route' => 'dashboard',
                'login_route' => 'login',
                'hosts' => ['cp.example.test', 'vendors.example.test'],
                'consumers' => [
                    'vendors.example.test' => [
                        'name' => 'vendor',
                        'application_id' => 'app-vendor-1',
                        'client_id' => 'client-vendor-1',
                        'client_secret' => 'secret-vendor-1',
                        'redirect_uri' => 'https://vendors.example.test/auth/callback',
                        'logout_redirect_uri' => 'https://vendors.example.test/signed-out',
                        'post_login_route' => 'vendor.portal',
                        'login_route' => 'login',
                    ],
                ],
                'local_logout_overrides' => [
                    'vendor_impersonation' => 'https://cp.example.test/vendors',
                ],
                'user_model' => TestUser::class,
                'auto_link_verified_email' => true,
                'provision_missing_users' => true,
                'sync_fields' => [
                    'name' => 'name',
                    'email' => 'email',
                    'phone' => 'phone',
                ],
                'resource' => [
                    'client_id' => 'resource-cp-1',
                    'client_secret' => 'resource-secret-1',
                ],
                'services' => [
                    'mss' => [
                        'base_url' => 'https://mss.example.test',
                        'application_id' => 'app-mss-1',
                        'client_id' => 'svc-cp-to-mss',
                        'client_secret' => 'svc-secret-1',
                        'scopes' => ['tasks.create'],
                    ],
                ],
                'webhook_secret' => 'whsec-current-secret',
                'webhook_previous_secret' => 'whsec-previous-secret',
                'webhook_auto_sync' => true,
            ],
        ));
    }

    protected function defineDatabaseMigrations(): void
    {
        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->timestamp('email_verified_at')->nullable();
            $table->string('password');
            $table->string('phone')->nullable();
            $table->boolean('active')->default(true);
            $table->rememberToken();
            $table->timestamps();
        });

        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
    }

    protected function defineWebRoutes($router): void
    {
        Route::middleware('web')->group(function (): void {
            IdentityRoutes::session();
            IdentityRoutes::oidc();
            IdentityRoutes::webhooks();
            IdentityRoutes::delegation();

            Route::get('/dashboard', static fn () => response('dashboard'))->middleware('auth')->name('dashboard');
            Route::get('/vendor-portal', static fn () => response('vendor-portal'))->middleware('auth')->name('vendor.portal');
            Route::get('/staff-only', static fn () => response('staff-ok'))->middleware(['auth', 'identity.staff'])->name('staff.only');
            Route::get('/admin-only', static fn () => response('admin-ok'))->middleware(['auth', 'identity.admin'])->name('admin.only');
            Route::post('/orders/refund', static fn () => response()->json(['refunded' => true]))->middleware(['auth', 'identity.permission:orders.refund']);
            Route::post('/orders/stacked-write', static fn () => response()->json(['ok' => true]))
                ->middleware(['auth', 'identity.staff', 'identity.admin', 'identity.role:admin,ops', 'identity.permission:orders.refund|orders.cancel']);
            Route::get('/ops-only', static fn () => response('ops-ok'))->middleware(['auth', 'identity.role:ops,admin']);
        });

        Route::post('/api/internal/tasks', static fn () => response()->json(['ok' => true]))
            ->middleware('identity.service:tasks.create');
        Route::get('/api/internal/status', static fn () => response()->json(['ok' => true]))
            ->middleware('identity.service:status.read');
    }

    /**
     * Generate an Ed25519 keypair + matching JWKS response + signed JWT helper.
     *
     * @param  array<string, mixed>  $claims
     * @return array{jwt: string, jwks: array{keys: list<array<string, string>>}}
     */
    protected function makeSignedJwt(array $claims, string $kid = 'kid-test-1'): array
    {
        $keypair = sodium_crypto_sign_keypair();
        $secretKey = sodium_crypto_sign_secretkey($keypair);
        $publicKey = sodium_crypto_sign_publickey($keypair);

        $b64 = static fn (string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');

        $header = $b64(json_encode(['alg' => 'EdDSA', 'typ' => 'JWT', 'kid' => $kid], JSON_THROW_ON_ERROR));
        $payload = $b64(json_encode($claims, JSON_THROW_ON_ERROR));
        $signature = $b64(sodium_crypto_sign_detached($header.'.'.$payload, $secretKey));

        return [
            'jwt' => "{$header}.{$payload}.{$signature}",
            'jwks' => [
                'keys' => [[
                    'kty' => 'OKP',
                    'crv' => 'Ed25519',
                    'kid' => $kid,
                    'x' => $b64($publicKey),
                ]],
            ],
        ];
    }
}
