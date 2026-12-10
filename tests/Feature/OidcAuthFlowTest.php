<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Tests\Fixtures\TestUser;
use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Support\Facades\Http;

it('completes OIDC Authorization Code + PKCE login, verifies Ed25519 JWT, syncs User, and logs out cleanly', function (): void {
    $user = TestUser::query()->create([
        'name' => 'Old Name',
        'email' => 'nicolas@example.test',
        'password' => bcrypt('secret'),
    ]);

    $redirect = $this->get('https://cp.example.test/auth/redirect');
    $redirect->assertRedirect();

    $location = (string) $redirect->headers->get('Location');
    parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

    expect($location)->toStartWith('https://accounts.example.test/api/auth/oauth2/authorize?')
        ->and($query['client_id'])->toBe('client-cp-1')
        ->and($query['code_challenge_method'])->toBe('S256')
        ->and($query['state'])->not->toBeEmpty()
        ->and($query['nonce'])->not->toBeEmpty();

    $signed = $this->makeSignedJwt([
        'iss' => 'https://accounts.example.test/api/auth',
        'sub' => 'sub-nicolas-1',
        'aud' => 'client-cp-1',
        'nonce' => $query['nonce'],
        'urn:identity-platform:application' => 'app-cp-1',
        'email' => 'nicolas@example.test',
        'email_verified' => true,
        'name' => 'Nicolas Vlachos',
        'sid' => 'sid-1',
        'exp' => time() + 600,
    ]);

    Http::fake([
        'https://accounts.example.test/api/auth/oauth2/token' => Http::response([
            'access_token' => 'atk-live-1',
            'refresh_token' => 'rtk-live-1',
            'id_token' => $signed['jwt'],
            'expires_in' => 300,
        ]),
        'https://accounts.example.test/api/auth/jwks' => Http::response($signed['jwks']),
        'https://accounts.example.test/api/auth/oauth2/userinfo' => Http::response([
            'sub' => 'sub-nicolas-1',
            'email' => 'nicolas@example.test',
            'email_verified' => true,
            'name' => 'Nicolas Vlachos',
        ]),
        'https://accounts.example.test/api/authorization/contexts' => Http::response([
            'contexts' => [['selection' => ['organizationId' => 'org-1']]],
        ]),
        'https://accounts.example.test/api/authorization/snapshot' => Http::response([
            'roles' => ['admin'],
            'permissions' => ['staff.access', 'admin.access', 'orders.refund'],
            'organization_id' => 'org-1',
        ]),
    ]);

    $callback = $this->get('https://cp.example.test/auth/callback?'.http_build_query([
        'code' => 'auth-code-123',
        'state' => $query['state'],
        'iss' => 'https://accounts.example.test/api/auth',
    ]));

    $callback->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($user);

    $user->refresh();
    expect($user->identity_subject)->toBe('sub-nicolas-1')
        ->and($user->name)->toBe('Nicolas Vlachos')
        ->and($user->identityRoles())->toBe(['admin'])
        ->and($user->identityPermissions())->toContain('staff.access', 'admin.access', 'orders.refund')
        ->and($user->identity_organization_id)->toBe('org-1');

    // Central OIDC logout uses id_token_hint and returns via /signed-out -> /?type=logout
    $logout = $this->post('https://cp.example.test/logout');
    $logout->assertRedirect();
    expect((string) $logout->headers->get('Location'))
        ->toStartWith('https://accounts.example.test/api/auth/oauth2/end-session?')
        ->toContain('id_token_hint=');

    $this->assertGuest();

    $this->get('https://cp.example.test/signed-out?state=xyz')
        ->assertRedirect('/?type=logout');

    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/auth/oauth2/token');
});

it('resolves host-specific OIDC consumers and supports config-driven local_logout_overrides', function (): void {
    $vendorRedirect = $this->get('https://vendors.example.test/auth/redirect');
    $vendorRedirect->assertRedirect();
    expect((string) $vendorRedirect->headers->get('Location'))
        ->toContain('client_id=client-vendor-1')
        ->toContain(urlencode('https://vendors.example.test/auth/callback'));

    $staff = TestUser::query()->create([
        'name' => 'Staff',
        'email' => 'staff@example.test',
        'password' => bcrypt('secret'),
    ]);

    // When `vendor_impersonation` is in session, logout terminates only the local session
    // and redirects to the configured local override without calling central end-session.
    $response = $this->actingAs($staff)
        ->withSession([
            'vendor_impersonation' => ['vendor_id' => 'v-1'],
            'identity' => ['session' => ['id_token' => 'should-not-end-central']],
        ])
        ->withHeader('X-Inertia', 'true')
        ->post('https://vendors.example.test/logout');

    $response->assertStatus(409);
    expect($response->headers->get('X-Inertia-Location'))->toBe('https://cp.example.test/vendors');
    $this->assertGuest();
});

it('does not leak internal exception messages on failed OIDC callback', function (): void {
    Http::fake([
        'https://accounts.example.test/api/auth/oauth2/token' => Http::response([
            'error' => 'invalid_grant',
            'error_description' => 'INTERNAL-SECRET-DETAIL-XYZ',
        ], 400),
    ]);

    $response = $this->withSession([
        'identity.oidc' => [
            'state' => 'state-123',
            'nonce' => 'nonce-123',
            'verifier' => 'verifier-123',
            'return_to' => '/dashboard',
        ],
    ])->getJson('https://cp.example.test/auth/callback?code=bad-code&state=state-123');

    $response->assertStatus(401)
        ->assertJsonPath('message', 'Identity Platform authentication failed.');
    expect($response->getContent())->not->toContain('INTERNAL-SECRET-DETAIL-XYZ');
});

it('restricts delegation returnUrl to same-origin or relative paths to prevent open redirects', function (): void {
    $staff = TestUser::query()->create([
        'name' => 'Support Staff',
        'email' => 'support@example.test',
        'password' => bcrypt('secret'),
        'identity_roles' => ['admin'],
        'identity_permissions' => ['staff.access'],
    ]);

    Http::fake([
        'https://accounts.example.test/api/authorization/snapshot' => Http::response([
            'roles' => ['admin'],
            'permissions' => ['staff.access'],
        ], 200),
        'https://accounts.example.test/api/consumer/v1/delegations/start' => Http::response([
            'data' => ['id' => 'del-1', 'status' => 'active'],
        ], 200),
    ]);

    $session = [
        'identity' => [
            'session' => ['access_token' => 'atk-del-1', 'expires_at' => time() + 300],
            'authz' => ['roles' => ['admin'], 'permissions' => ['staff.access'], 'expires_at' => time() + 60],
        ],
    ];

    $this->actingAs($staff)->withSession($session)
        ->postJson('https://cp.example.test/identity/delegation/start', [
            'subjectId' => 'sub-target-1',
            'reason' => 'Investigating ticket',
            'returnUrl' => 'https://evil.example.net/steal',
        ])->assertStatus(422)->assertJsonValidationErrors(['returnUrl']);

    $this->actingAs($staff)->withSession($session)
        ->postJson('https://cp.example.test/identity/delegation/start', [
            'subjectId' => 'sub-target-1',
            'reason' => 'Investigating ticket',
            'returnUrl' => '//evil.example.net/steal',
        ])->assertStatus(422)->assertJsonValidationErrors(['returnUrl']);

    $this->actingAs($staff)->withSession($session)
        ->post('https://cp.example.test/identity/delegation/start', [
            'subjectId' => 'sub-target-1',
            'reason' => 'Investigating ticket',
            'returnUrl' => 'https://cp.example.test/support/done',
        ])->assertRedirect();

    $this->actingAs($staff)->withSession($session)
        ->post('https://cp.example.test/identity/delegation/start', [
            'subjectId' => 'sub-target-1',
            'reason' => 'Investigating ticket',
            'returnUrl' => '/support/done',
        ])->assertRedirect();
});
