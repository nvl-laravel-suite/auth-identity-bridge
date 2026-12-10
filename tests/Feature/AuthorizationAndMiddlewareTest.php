<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Facades\Identity;
use IdentityPlatform\Laravel\Tests\Fixtures\TestUser;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

it('enforces identity.staff, identity.admin, identity.role, and identity.permission middleware with live write refresh', function (): void {
    $staff = TestUser::query()->create([
        'name' => 'Editor',
        'email' => 'editor@example.test',
        'password' => bcrypt('secret'),
        'identity_roles' => ['editor'],
        'identity_permissions' => ['staff.access'],
    ]);

    $this->actingAs($staff)->get('https://cp.example.test/staff-only')->assertOk();
    $this->actingAs($staff)->get('https://cp.example.test/admin-only')->assertForbidden();
    $this->actingAs($staff)->get('https://cp.example.test/ops-only')->assertForbidden();

    // Non-GET write refreshes snapshot live from Identity Platform
    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::sequence()
            ->push(['roles' => ['ops'], 'permissions' => ['staff.access', 'orders.refund']], 200)
            ->push(['roles' => ['ops'], 'permissions' => ['staff.access']], 200),
    ]);

    $this->actingAs($staff)
        ->withSession([
            'identity' => [
                'session' => ['access_token' => 'live-token', 'expires_at' => time() + 300],
                'authz' => ['roles' => ['editor'], 'permissions' => ['staff.access'], 'expires_at' => time() + 60],
            ],
        ])
        ->postJson('https://cp.example.test/orders/refund')
        ->assertOk()
        ->assertJsonPath('refunded', true);

    // Subsequent write when permission is revoked fails closed (403)
    $this->actingAs($staff)
        ->postJson('https://cp.example.test/orders/refund')
        ->assertForbidden();

    // Explicit null user never leaks currently authenticated user
    expect(Identity::access()->isStaff(null))->toBeFalse()
        ->and(Identity::access()->hasPermission('staff.access', user: null))->toBeFalse();
});

it('recovers cleanly from expired or 401 OIDC sessions on browser redirect and returns 401 on JSON', function (): void {
    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::response(['error' => 'token_inactive'], 401),
    ]);

    $admin = TestUser::query()->create([
        'name' => 'Admin',
        'email' => 'admin@example.test',
        'password' => bcrypt('secret'),
        'identity_roles' => ['admin'],
        'identity_permissions' => ['staff.access', 'admin.access'],
    ]);

    // Browser GET with expired access token and no refresh token -> logs out and redirects to login preserving url.intended
    $browser = $this->actingAs($admin)
        ->withSession([
            'identity' => [
                'session' => ['access_token' => 'expired', 'expires_at' => time() - 60],
                'authz' => ['roles' => ['admin'], 'permissions' => ['staff.access'], 'expires_at' => time() - 60],
            ],
        ])
        ->get('https://cp.example.test/staff-only');

    $browser->assertRedirect('https://cp.example.test/login');
    $this->assertGuest();
    expect(session('url.intended'))->toBe('https://cp.example.test/staff-only');

    // JSON write when snapshot returns 401 -> 401 Unauthorized (never falls back to stale DB columns)
    $this->actingAs($admin)
        ->withSession([
            'identity' => [
                'session' => ['access_token' => 'revoked-token', 'expires_at' => time() + 300],
                'authz' => ['roles' => ['admin'], 'permissions' => ['orders.refund'], 'expires_at' => time() + 60],
            ],
        ])
        ->postJson('https://cp.example.test/orders/refund')
        ->assertUnauthorized();
});

it('deduplicates stacked identity.* middleware into a single Identity Platform snapshot call per write request', function (): void {
    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::response([
            'roles' => ['admin'],
            'permissions' => ['staff.access', 'admin.access', 'orders.refund'],
        ], 200),
    ]);

    $admin = TestUser::query()->create([
        'name' => 'Stacked Admin',
        'email' => 'stacked@example.test',
        'password' => bcrypt('secret'),
        'identity_subject' => 'sub-stacked-1',
    ]);

    // Route stacks 4 middleware: identity.staff + identity.admin + identity.role + identity.permission
    $this->actingAs($admin)
        ->withSession([
            'identity' => [
                'session' => ['access_token' => 'live-token-stacked', 'expires_at' => time() + 300],
                'authz' => ['roles' => ['editor'], 'permissions' => ['staff.access'], 'expires_at' => time() + 60],
            ],
        ])
        ->postJson('https://cp.example.test/orders/stacked-write')
        ->assertOk()
        ->assertJsonPath('ok', true);

    Http::assertSentCount(1);
});

it('invalidates unexpired session snapshots immediately when a webhook invalidates the subject', function (): void {
    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::sequence()
            ->push(['roles' => ['admin'], 'permissions' => ['staff.access', 'admin.access']], 200)
            ->push(['roles' => ['viewer'], 'permissions' => ['staff.access']], 200),
    ]);

    $user = TestUser::query()->create([
        'name' => 'Webhook Subject',
        'email' => 'webhook-sub@example.test',
        'password' => bcrypt('secret'),
        'identity_subject' => 'sub-webhook-inv-1',
        'identity_roles' => ['admin'],
        'identity_permissions' => ['staff.access', 'admin.access'],
    ]);

    // Initial write fetches & caches snapshot with admin.access for 60s
    $this->actingAs($user)
        ->withSession([
            'identity' => [
                'session' => ['access_token' => 'tok-wh-1', 'expires_at' => time() + 300],
            ],
        ])
        ->get('https://cp.example.test/admin-only')
        ->assertOk();

    // Cached GET uses session snapshot (still only 1 HTTP call total)
    $this->actingAs($user)->get('https://cp.example.test/admin-only')->assertOk();
    Http::assertSentCount(1);

    // Webhook invalidates the subject across all sessions/workers
    Identity::access()->invalidateSubject('sub-webhook-inv-1');

    // Very next GET ignores unexpired session cache, refetches live, and denies admin-only (403)
    $this->actingAs($user)->get('https://cp.example.test/admin-only')->assertForbidden();
    Http::assertSentCount(2);
});

it('retries snapshot once on 401 via refresh_token rotation and shares rotated tokens across concurrent requests', function (): void {
    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::sequence()
            ->push(['error' => 'token_expired'], 401)
            ->push(['roles' => ['ops'], 'permissions' => ['staff.access', 'orders.refund']], 200),
        'https://accounts.example.test/api/auth/oauth2/token' => Http::response([
            'access_token' => 'atk-rotated-2',
            'refresh_token' => 'rtk-rotated-2',
            'expires_in' => 300,
        ], 200),
    ]);

    $user = TestUser::query()->create([
        'name' => 'Rotating User',
        'email' => 'rotate@example.test',
        'password' => bcrypt('secret'),
        'identity_subject' => 'sub-rotate-1',
    ]);

    $this->actingAs($user)
        ->withSession([
            'identity' => [
                'session' => [
                    'access_token' => 'atk-stale-1',
                    'refresh_token' => 'rtk-initial-1',
                    'expires_at' => time() + 120,
                ],
            ],
        ])
        ->postJson('https://cp.example.test/orders/refund')
        ->assertOk()
        ->assertJsonPath('refunded', true);

    expect(session('identity.session.access_token'))->toBe('atk-rotated-2')
        ->and(session('identity.session.refresh_token'))->toBe('rtk-rotated-2');

    // Simulate a sibling concurrent request holding the old refresh_token:
    // it adopts the 15s handoff tokens without making a duplicate token-endpoint call.
    session()->put('identity.session', [
        'access_token' => 'atk-stale-1',
        'refresh_token' => 'rtk-initial-1',
        'expires_at' => time() - 10,
    ]);

    expect(Identity::access()->accessToken())->toBe('atk-rotated-2');
    Http::assertSentCount(3); // 1st 401 snapshot + 1 refresh + 2nd 200 snapshot (no 2nd refresh!)
});

it('honors authz_fresh_window_seconds to avoid redundant live calls across rapid write bursts', function (): void {
    config()->set('identity.authz_fresh_window_seconds', 10);

    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::response([
            'roles' => ['ops'],
            'permissions' => ['staff.access', 'orders.refund'],
        ], 200),
    ]);

    $user = TestUser::query()->create([
        'name' => 'Burst User',
        'email' => 'burst@example.test',
        'password' => bcrypt('secret'),
        'identity_subject' => 'sub-burst-1',
    ]);

    $this->actingAs($user)
        ->withSession([
            'identity' => [
                'session' => ['access_token' => 'atk-burst-1', 'expires_at' => time() + 300],
            ],
        ])
        ->postJson('https://cp.example.test/orders/refund')
        ->assertOk();

    // Second write 1ms later reuses the just-fetched snapshot within the 10s grace window
    $this->actingAs($user)
        ->postJson('https://cp.example.test/orders/refund')
        ->assertOk();

    Http::assertSentCount(1);
});

it('resolves authenticated users from the configured identity.guard in identity middleware', function (): void {
    config()->set('auth.guards.portal', [
        'driver' => 'session',
        'provider' => 'users',
    ]);
    config()->set('identity.guard', 'portal');

    Route::middleware(['web', 'identity.staff'])->get('/portal-staff', static fn () => response('ok'));
    Route::middleware(['web', 'identity.admin'])->get('/portal-admin', static fn () => response('ok'));
    Route::middleware(['web', 'identity.role:admin'])->get('/portal-role', static fn () => response('ok'));
    Route::middleware(['web', 'identity.permission:orders.refund'])->get('/portal-perm', static fn () => response('ok'));

    $admin = TestUser::query()->create([
        'name' => 'Portal Admin',
        'email' => 'portal-admin@example.test',
        'password' => bcrypt('secret'),
        'identity_roles' => ['admin'],
        'identity_permissions' => ['staff.access', 'admin.access', 'orders.refund'],
    ]);

    // Authenticated only on `web`, NOT on configured `portal` guard -> 401 on all 4 middleware.
    $this->actingAs($admin, 'web')->get('https://cp.example.test/portal-staff')->assertUnauthorized();
    $this->actingAs($admin, 'web')->get('https://cp.example.test/portal-admin')->assertUnauthorized();
    $this->actingAs($admin, 'web')->get('https://cp.example.test/portal-role')->assertUnauthorized();
    $this->actingAs($admin, 'web')->get('https://cp.example.test/portal-perm')->assertUnauthorized();

    // Authenticated on `portal` guard -> allowed through all 4 middleware.
    $this->actingAs($admin, 'portal')->get('https://cp.example.test/portal-staff')->assertOk();
    $this->actingAs($admin, 'portal')->get('https://cp.example.test/portal-admin')->assertOk();
    $this->actingAs($admin, 'portal')->get('https://cp.example.test/portal-role')->assertOk();
    $this->actingAs($admin, 'portal')->get('https://cp.example.test/portal-perm')->assertOk();
});
