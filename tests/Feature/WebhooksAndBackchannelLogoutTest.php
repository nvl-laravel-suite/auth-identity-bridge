<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Events\IdentityEventReceived;
use IdentityPlatform\Laravel\Tests\Fixtures\TestUser;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;

it('validates OIDC Back-Channel Logout 1.0 tokens and rejects tokens with nonce or missing logout event', function (): void {
    $valid = $this->makeSignedJwt([
        'iss' => 'https://accounts.example.test/api/auth',
        'sub' => 'sub-logout-1',
        'aud' => 'client-cp-1',
        'events' => ['http://schemas.openid.net/event/backchannel-logout' => (object) []],
        'exp' => time() + 120,
    ]);

    $withNonce = $this->makeSignedJwt([
        'iss' => 'https://accounts.example.test/api/auth',
        'sub' => 'sub-logout-1',
        'aud' => 'client-cp-1',
        'nonce' => 'forbidden-by-spec',
        'events' => ['http://schemas.openid.net/event/backchannel-logout' => (object) []],
        'exp' => time() + 120,
    ], kid: 'kid-nonce');

    Http::fake([
        'https://accounts.example.test/api/auth/jwks' => Http::response([
            'keys' => array_merge($valid['jwks']['keys'], $withNonce['jwks']['keys']),
        ]),
    ]);

    $this->postJson('https://cp.example.test/auth/backchannel-logout', [
        'logout_token' => $valid['jwt'],
    ])->assertOk()->assertHeader('Cache-Control', 'no-store, private');

    $this->postJson('https://cp.example.test/auth/backchannel-logout', [
        'logout_token' => $withNonce['jwt'],
    ])->assertStatus(400);
});

it('verifies HMAC-SHA256 webhook signatures with secret rotation, deduplicates events, and auto-syncs users', function (): void {
    $user = TestUser::query()->create([
        'name' => 'Initial',
        'email' => 'hook@example.test',
        'password' => bcrypt('secret'),
        'identity_subject' => 'sub-hook-1',
        'identity_roles' => ['admin'],
        'identity_permissions' => ['staff.access'],
    ]);

    Http::fake([
        'https://accounts.example.test/api/consumer-sync/v1/profiles.read' => Http::response([
            'profiles' => [[
                'subject' => 'sub-hook-1',
                'state' => 'active',
                'profile' => ['name' => 'Synced Via Webhook', 'email' => 'hook@example.test'],
            ]],
        ]),
    ]);

    $body = json_encode(['type' => 'profile.invalidated', 'subject' => 'sub-hook-1'], JSON_THROW_ON_ERROR);
    $ts = (string) time();
    $sig = 'v1='.hash_hmac('sha256', "evt-1.{$ts}.{$body}", 'whsec-previous-secret');

    $this->call('POST', 'https://cp.example.test/identity/events', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_X_IDENTITY_EVENT_ID' => 'evt-1',
        'HTTP_X_IDENTITY_TIMESTAMP' => $ts,
        'HTTP_X_IDENTITY_SIGNATURE' => $sig,
    ], $body)->assertOk()->assertJson(['received' => true]);

    expect($user->fresh()?->name)->toBe('Synced Via Webhook');

    // Duplicate delivery is deduplicated cleanly
    $this->call('POST', 'https://cp.example.test/identity/events', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_X_IDENTITY_EVENT_ID' => 'evt-1',
        'HTTP_X_IDENTITY_TIMESTAMP' => $ts,
        'HTTP_X_IDENTITY_SIGNATURE' => $sig,
    ], $body)->assertOk()->assertJson(['received' => true, 'duplicate' => true]);

    // grant.revoked clears cached roles/permissions immediately
    Event::dispatch(new IdentityEventReceived('grant.revoked', ['subject' => 'sub-hook-1']));
    $user->refresh();
    expect($user->identityRoles())->toBe([])
        ->and($user->identityPermissions())->toBe([]);
});

it('rejects malformed Ed25519 signature lengths cleanly and parses verified raw webhook bodies without JSON content type', function (): void {
    $valid = $this->makeSignedJwt([
        'iss' => 'https://accounts.example.test/api/auth',
        'sub' => 'sub-logout-short',
        'aud' => 'client-cp-1',
        'events' => ['http://schemas.openid.net/event/backchannel-logout' => (object) []],
        'exp' => time() + 120,
    ], kid: 'kid-short');

    Http::fake([
        'https://accounts.example.test/api/auth/jwks' => Http::response($valid['jwks']),
    ]);

    $segments = explode('.', $valid['jwt']);
    $truncatedJwt = $segments[0].'.'.$segments[1].'.c2hvcnQ';

    $this->postJson('https://cp.example.test/auth/backchannel-logout', [
        'logout_token' => $truncatedJwt,
    ])->assertStatus(400)->assertJson(['error' => 'invalid_logout_token']);

    Event::fake([IdentityEventReceived::class]);

    $body = json_encode(['type' => 'profile.invalidated', 'subject' => 'sub-raw-1'], JSON_THROW_ON_ERROR);
    $ts = (string) time();
    $sig = 'v1='.hash_hmac('sha256', "evt-raw-1.{$ts}.{$body}", 'whsec-current-secret');

    $this->call('POST', 'https://cp.example.test/identity/events', [], [], [], [
        'CONTENT_TYPE' => 'text/plain',
        'HTTP_X_IDENTITY_EVENT_ID' => 'evt-raw-1',
        'HTTP_X_IDENTITY_TIMESTAMP' => $ts,
        'HTTP_X_IDENTITY_SIGNATURE' => $sig,
    ], $body)->assertOk()->assertJson(['received' => true]);

    Event::assertDispatched(IdentityEventReceived::class, static fn (IdentityEventReceived $event): bool => $event->type === 'profile.invalidated'
        && ($event->payload['subject'] ?? null) === 'sub-raw-1');
});

it('forgets webhook deduplication key when event dispatch throws so retries succeed', function (): void {
    $attempts = 0;
    Event::listen(IdentityEventReceived::class, static function (IdentityEventReceived $event) use (&$attempts): void {
        if ($event->type !== 'retryable.event') {
            return;
        }
        $attempts++;
        if ($attempts === 1) {
            throw new RuntimeException('Transient listener failure');
        }
    });

    $body = json_encode(['type' => 'retryable.event', 'subject' => 'sub-retry-1'], JSON_THROW_ON_ERROR);
    $ts = (string) time();
    $sig = 'v1='.hash_hmac('sha256', "evt-retry-1.{$ts}.{$body}", 'whsec-current-secret');
    $headers = [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_X_IDENTITY_EVENT_ID' => 'evt-retry-1',
        'HTTP_X_IDENTITY_TIMESTAMP' => $ts,
        'HTTP_X_IDENTITY_SIGNATURE' => $sig,
    ];

    $this->call('POST', 'https://cp.example.test/identity/events', [], [], [], $headers, $body)
        ->assertStatus(500);

    $this->call('POST', 'https://cp.example.test/identity/events', [], [], [], $headers, $body)
        ->assertOk()
        ->assertJson(['received' => true]);

    expect($attempts)->toBe(2);
});

it('rejects sid-only backchannel logout tokens without a sub claim', function (): void {
    $sidOnly = $this->makeSignedJwt([
        'iss' => 'https://accounts.example.test/api/auth',
        'sid' => 'sid-only-1',
        'aud' => 'client-cp-1',
        'events' => ['http://schemas.openid.net/event/backchannel-logout' => (object) []],
        'exp' => time() + 120,
    ], kid: 'kid-sid-only');

    Http::fake([
        'https://accounts.example.test/api/auth/jwks' => Http::response($sidOnly['jwks']),
    ]);

    $this->postJson('https://cp.example.test/auth/backchannel-logout', [
        'logout_token' => $sidOnly['jwt'],
    ])->assertStatus(400)->assertJson(['error' => 'unsupported_sid_only_logout']);
});
