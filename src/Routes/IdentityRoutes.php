<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Routes;

use IdentityPlatform\Laravel\Http\Controllers\IdentityAuthController;
use IdentityPlatform\Laravel\Http\Controllers\IdentityDelegationController;
use IdentityPlatform\Laravel\Http\Controllers\IdentityWebhookController;
use Illuminate\Support\Facades\Route;

/**
 * Single-line route registration helpers for any Laravel app (`app`, `portal`, `notifications`, etc.).
 *
 * Example in `routes/web.php`:
 *   IdentityRoutes::oidc();
 *   IdentityRoutes::webhooks();
 *   IdentityRoutes::delegation();
 *
 * @api
 */
final class IdentityRoutes
{
    /**
     * Register interactive login, forgot-password, and logout routes backed by Identity Platform.
     */
    public static function session(): void
    {
        Route::middleware('guest')->group(function (): void {
            Route::get('login', [IdentityAuthController::class, 'redirect'])->name('login');
            Route::get('forgot-password', [IdentityAuthController::class, 'security'])->name('password.request');
        });

        Route::middleware('auth')->group(function (): void {
            Route::post('logout', [IdentityAuthController::class, 'logout'])->name('logout');
        });

        Route::prefix('auth')->group(function (): void {
            Route::redirect('login', '/login');
            Route::redirect('logout', '/logout');
        });
    }

    /**
     * Register OIDC redirect, callback, and signed-out endpoints for a host.
     */
    public static function oidc(string $namePrefix = 'identity.'): void
    {
        Route::get('auth/redirect', [IdentityAuthController::class, 'redirect'])->name($namePrefix.'redirect');
        Route::get('auth/callback', [IdentityAuthController::class, 'callback'])->name($namePrefix.'callback');
        Route::get('signed-out', [IdentityAuthController::class, 'signedOut'])->name($namePrefix.'signed-out');
    }

    /**
     * Register OIDC Back-Channel Logout 1.0 and signed delivery webhook endpoints.
     * Remember to exempt `auth/backchannel-logout` and `identity/events` from CSRF in `bootstrap/app.php`.
     */
    public static function webhooks(string $namePrefix = 'identity.'): void
    {
        Route::post('auth/backchannel-logout', [IdentityWebhookController::class, 'backchannelLogout'])->name($namePrefix.'backchannel-logout');
        Route::post('identity/events', [IdentityWebhookController::class, 'events'])->name($namePrefix.'events');
    }

    /**
     * Register Identity Platform scoped support delegation (impersonation) endpoints.
     */
    public static function delegation(string $namePrefix = 'identity.delegation.'): void
    {
        Route::middleware(['auth'])->prefix('identity/delegation')->name($namePrefix)->group(function (): void {
            Route::post('start', [IdentityDelegationController::class, 'start'])->name('start');
            Route::get('redeem', [IdentityDelegationController::class, 'redeem'])->name('redeem');
            Route::post('stop', [IdentityDelegationController::class, 'stop'])->name('stop');
        });
    }
}
