<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Facades\Identity;
use IdentityPlatform\Laravel\Tests\Fixtures\TestUser;
use Illuminate\Support\Facades\Http;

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
