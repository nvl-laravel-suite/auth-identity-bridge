<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Support\Facades\Http;

it('authenticates outbound M2M calls via Http::identityService macro and caches the token', function (): void {
    Http::fake([
        'https://accounts.example.test/api/service-auth/oauth2/token' => Http::response([
            'access_token' => 'm2m-token-1',
            'expires_in' => 600,
        ]),
        'https://mss.example.test/api/internal/tasks' => Http::response(['created' => true], 201),
    ]);

    $response = Http::identityService('mss', ['tasks.create'])->post('/api/internal/tasks', ['title' => 'Ping']);
    expect($response->status())->toBe(201);

    // Second call reuses cached M2M token
    Http::identityService('mss', ['tasks.create'])->post('/api/internal/tasks', ['title' => 'Pong']);

    Http::assertSentCount(3);
    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/service-auth/oauth2/token'
        && $req['resource'] === 'urn:identity-platform:application:app-mss-1'
        && $req['scope'] === 'tasks.create');
});

it('verifies inbound M2M Bearer JWTs and idp_mk_ machine keys via identity.service middleware', function (): void {
    Http::fake([
        'https://accounts.example.test/api/service-auth/verify' => Http::response([
            'application_id' => 'app-cp-1',
            'audience' => 'urn:identity-platform:application:app-cp-1',
            'permissions' => ['tasks.create'],
        ]),
        'https://accounts.example.test/api/service-auth/verify-key' => Http::response([
            'application_id' => 'app-cp-1',
            'audience' => 'urn:identity-platform:application:app-cp-1',
            'permissions' => ['status.read'],
            'expires_at' => now()->addMinutes(5)->toIso8601String(),
        ]),
    ]);

    // Missing Bearer token -> 401
    $this->postJson('/api/internal/tasks')->assertUnauthorized();

    // Valid OAuth2 JWT with required permission -> 200
    $this->withToken('eyJ-service-jwt')->postJson('/api/internal/tasks')->assertOk();

    // Valid machine key on GET -> verified via /verify-key and cached
    $this->withToken('idp_mk_live_secret')->getJson('/api/internal/status')->assertOk();
    $this->withToken('idp_mk_live_secret')->getJson('/api/internal/status')->assertOk();

    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/service-auth/verify-key'
        && $req['key'] === 'idp_mk_live_secret');
});
