<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Facades\Identity;
use IdentityPlatform\Laravel\Tests\Fixtures\TestUser;
use Illuminate\Database\QueryException;
use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Support\Facades\Http;

it('sends Consumer v1 envelope payloads across roles, invitations, recovery, verification, and email change', function (): void {
    Http::fake([
        'https://accounts.example.test/api/consumer/v1/app/roles/options' => Http::response([
            'data' => ['roles' => [['id' => 'role-1', 'name' => 'Admin']]],
        ]),
        'https://accounts.example.test/api/consumer/v1/app/invitations/create' => Http::response([
            'data' => ['id' => 'inv-1', 'status' => 'pending'],
        ]),
        'https://accounts.example.test/api/consumer/v1/app/users/recovery/send' => Http::response([
            'data' => ['queued' => true],
        ]),
        'https://accounts.example.test/api/consumer/v1/app/users/verification/send' => Http::response([
            'data' => ['queued' => true],
        ]),
        'https://accounts.example.test/api/consumer/v1/app/users/email-change/request' => Http::response([
            'data' => ['pendingEmail' => 'new@example.test'],
        ]),
    ]);

    $roles = Identity::roleOptions(accessToken: 'tok-1', consumerName: 'vendor');
    expect($roles['data']['roles'][0]['id'])->toBe('role-1');

    Identity::createInvitation(['email' => 'partner@example.test', 'roleIds' => ['role-1']], accessToken: 'tok-1', consumerName: 'vendor');
    Identity::sendUserRecovery('sub-1', 'Admin reset requested', accessToken: 'tok-1');
    Identity::sendUserVerification('sub-1', 'Admin verification resend', accessToken: 'tok-1');
    Identity::requestUserEmailChange('sub-1', 'new@example.test', 4, 'Admin verified email change', accessToken: 'tok-1');

    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/consumer/v1/app/roles/options'
        && $req->hasHeader('Authorization', 'Basic '.base64_encode('client-vendor-1:secret-vendor-1'))
        && $req['token'] === 'tok-1');

    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/consumer/v1/app/users/recovery/send'
        && $req->hasHeader('Authorization', 'Basic '.base64_encode('client-cp-1:secret-cp-1'))
        && data_get($req->data(), 'input.userId') === 'sub-1');

    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/consumer/v1/app/users/verification/send'
        && data_get($req->data(), 'input.userId') === 'sub-1');

    Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/consumer/v1/app/users/email-change/request'
        && data_get($req->data(), 'input.newEmail') === 'new@example.test'
        && data_get($req->data(), 'input.expectedVersion') === 4);
});

it('supports 2-way user sync and import via Consumer Sync v1 and Artisan commands', function (): void {
    $local = TestUser::query()->create([
        'name' => 'Before Sync',
        'email' => 'alice@example.test',
        'password' => bcrypt('secret'),
    ]);

    Http::fake([
        'https://accounts.example.test/api/consumer-sync/v1/profiles.import' => Http::response([
            'mappings' => [[
                'sourceUserId' => (string) $local->id,
                'email' => 'alice@example.test',
                'subject' => 'sub-alice-1',
            ]],
        ]),
        'https://accounts.example.test/api/consumer-sync/v1/profiles.read' => Http::response([
            'profiles' => [[
                'subject' => 'sub-alice-1',
                'state' => 'active',
                'profile' => [
                    'name' => 'Alice Updated',
                    'email' => 'alice@example.test',
                    'phone' => '+359888123456',
                    'emailVerified' => true,
                ],
            ]],
        ]),
    ]);

    $this->artisan('identity:import --unlinked')->assertSuccessful();
    expect($local->fresh()?->identity_subject)->toBe('sub-alice-1');

    $this->artisan('identity:sync --subject=sub-alice-1')->assertSuccessful();
    $local->refresh();
    expect($local->name)->toBe('Alice Updated')
        ->and($local->phone)->toBe('+359888123456')
        ->and($local->email_verified_at)->not->toBeNull();
});

it('never hijacks an already-linked local user via email auto-link during login, pull, or reconciliation', function (): void {
    config()->set('identity.provision_missing_users', false);

    $victim = TestUser::query()->create([
        'name' => 'Victim',
        'email' => 'victim@example.test',
        'password' => bcrypt('secret'),
        'identity_subject' => 'sub-victim-1',
    ]);

    $sync = Identity::sync();

    // 1. OIDC login with verified email matching an already-linked user must NOT overwrite identity_subject.
    expect(fn () => $sync->resolveForLogin([
        'sub' => 'sub-attacker-2',
        'email' => 'victim@example.test',
        'email_verified' => true,
        'name' => 'Attacker',
    ]))->toThrow(RuntimeException::class);

    expect($victim->fresh()?->identity_subject)->toBe('sub-victim-1');

    // 2. reconcileAll must skip an unlinked subject whose email belongs to an already-linked local user.
    Http::fake([
        'https://accounts.example.test/api/consumer-sync/v1/profiles.list' => Http::response([
            'profiles' => [[
                'subject' => 'sub-attacker-2',
                'state' => 'active',
                'profile' => [
                    'email' => 'victim@example.test',
                    'emailVerified' => true,
                    'name' => 'Attacker',
                ],
            ]],
        ]),
        'https://accounts.example.test/api/consumer-sync/v1/profiles.read' => Http::response([
            'profiles' => [[
                'subject' => 'sub-attacker-2',
                'state' => 'active',
                'profile' => [
                    'email' => 'victim@example.test',
                    'name' => 'Attacker',
                ],
            ]],
        ]),
    ]);

    $result = $sync->reconcileAll();
    expect($result)->toBe(['synced' => 0, 'linked' => 0, 'skipped' => 1])
        ->and($victim->fresh()?->identity_subject)->toBe('sub-victim-1');

    // 3. pullOrProvisionBySubject must NOT hijack the already-linked row either (unique email prevents duplicate insert).
    expect(fn () => $sync->pullOrProvisionBySubject('sub-attacker-2', 'victim@example.test', 'Attacker'))
        ->toThrow(QueryException::class);

    expect($victim->fresh()?->identity_subject)->toBe('sub-victim-1');
});
