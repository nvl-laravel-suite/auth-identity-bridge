<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Callbacks\CallbackReceiver;
use IdentityPlatform\Laravel\Callbacks\CallbackRepository;
use IdentityPlatform\Laravel\Exceptions\IdentityException;
use IdentityPlatform\Laravel\Identity;
use IdentityPlatform\Laravel\Models\IdentitySession;
use IdentityPlatform\Laravel\Support\ConsumerRegistry;
use IdentityPlatform\Laravel\Tests\TestCase;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Str;

uses(TestCase::class);

function installMultiSurface(bool $invalidateSiblings): Identity
{
    $base = config('identity.consumers.one');

    $admin = $base;
    $admin['origin'] = 'https://identity.test';
    $admin['app_origin'] = 'https://giftcometrue.test';
    $admin['application_id'] = 'app-gct';
    $admin['browser']['client_id'] = 'web-admin';
    $admin['browser']['redirect_uri'] = 'https://giftcometrue.test/auth/callback';
    $admin['browser']['post_logout_redirect_uri'] = 'https://giftcometrue.test/signed-out';
    $admin['session']['cookie'] = '__Host-admin';
    $admin['routes']['guard'] = 'identity_admin';
    $admin['routes']['event_uri'] = 'https://giftcometrue.test/identity/events';
    $admin['routes']['backchannel_logout_uri'] = 'https://giftcometrue.test/auth/backchannel-logout';
    $admin['callbacks']['event_secret'] = str_repeat('a', 32);
    $admin['callbacks']['invalidate_same_app_siblings'] = $invalidateSiblings;
    $admin['users']['identity_projection_writer'] = 'admin';
    $admin['sync']['enabled'] = true;

    $vendor = $admin;
    $vendor['app_origin'] = 'https://vendors.giftcometrue.test';
    $vendor['browser']['client_id'] = 'web-vendor';
    $vendor['browser']['redirect_uri'] = 'https://vendors.giftcometrue.test/auth/callback';
    $vendor['browser']['post_logout_redirect_uri'] = 'https://vendors.giftcometrue.test/signed-out';
    $vendor['session']['cookie'] = '__Host-vendor';
    $vendor['routes']['guard'] = 'identity_vendor';
    $vendor['routes']['event_uri'] = 'https://vendors.giftcometrue.test/identity/events';
    $vendor['routes']['backchannel_logout_uri'] = 'https://vendors.giftcometrue.test/auth/backchannel-logout';
    $vendor['callbacks']['event_secret'] = str_repeat('v', 32);
    $vendor['callbacks']['invalidate_same_app_siblings'] = false;

    $otherApp = $admin;
    $otherApp['app_origin'] = 'https://other-app.giftcometrue.test';
    $otherApp['application_id'] = 'app-other';
    $otherApp['browser']['client_id'] = 'web-other-app';
    $otherApp['browser']['redirect_uri'] = 'https://other-app.giftcometrue.test/auth/callback';
    $otherApp['browser']['post_logout_redirect_uri'] = 'https://other-app.giftcometrue.test/signed-out';
    $otherApp['session']['cookie'] = '__Host-other-app';
    $otherApp['routes']['guard'] = 'identity_other_app';
    $otherApp['routes']['event_uri'] = 'https://other-app.giftcometrue.test/identity/events';
    $otherApp['routes']['backchannel_logout_uri'] = 'https://other-app.giftcometrue.test/auth/backchannel-logout';
    $otherApp['callbacks']['event_secret'] = str_repeat('o', 32);
    $otherApp['callbacks']['invalidate_same_app_siblings'] = false;

    $otherOrigin = $admin;
    $otherOrigin['origin'] = 'https://other-identity.test';
    $otherOrigin['app_origin'] = 'https://other-origin.giftcometrue.test';
    $otherOrigin['browser']['client_id'] = 'web-other-origin';
    $otherOrigin['browser']['redirect_uri'] = 'https://other-origin.giftcometrue.test/auth/callback';
    $otherOrigin['browser']['post_logout_redirect_uri'] = 'https://other-origin.giftcometrue.test/signed-out';
    $otherOrigin['session']['cookie'] = '__Host-other-origin';
    $otherOrigin['routes']['guard'] = 'identity_other_origin';
    $otherOrigin['routes']['event_uri'] = 'https://other-origin.giftcometrue.test/identity/events';
    $otherOrigin['routes']['backchannel_logout_uri'] = 'https://other-origin.giftcometrue.test/auth/backchannel-logout';
    $otherOrigin['callbacks']['event_secret'] = str_repeat('x', 32);
    $otherOrigin['callbacks']['invalidate_same_app_siblings'] = false;
    $otherOrigin['users']['identity_projection_writer'] = 'other_origin';

    config([
        'identity' => [
            'default_consumer' => 'admin',
            'connection' => null,
            'consumers' => [
                'admin' => $admin,
                'vendor' => $vendor,
                'other_app' => $otherApp,
                'other_origin' => $otherOrigin,
            ],
            'service_targets' => [],
            'passthrough' => [
                'origins' => [],
                'paths' => [],
            ],
        ],
    ]);

    app()->forgetInstance(ConsumerRegistry::class);
    app()->forgetInstance(Identity::class);

    return app(Identity::class);
}

function createSiblingSession(string $bindingHash, string $subject = 'user-1', string $sid = 'sid-1'): IdentitySession
{
    return IdentitySession::query()->create([
        'id' => (string) Str::uuid(),
        'binding_hash' => $bindingHash,
        'user_id' => null,
        'subject' => $subject,
        'sid' => $sid,
        'token_vault' => 'encrypted-fixture',
        'selection' => [],
        'snapshot' => ['permissions' => ['orders.read']],
        'application_context' => ['descriptor' => ['kind' => 'workspace', 'resourceId' => 'ws-1']],
        'context_version' => 4,
        'token_generation' => 0,
        'started_at' => now(),
        'last_activity_at' => now(),
        'expires_at' => now()->addHour(),
    ]);
}

/** @return array{body: string, headers: array<string, list<string>>} */
function signedSiblingEvent(string $type, ?string $subject, string $eventId = 'evt-1', string $secret = ''): array
{
    $secret = $secret !== '' ? $secret : str_repeat('a', 32);
    $body = json_encode([
        'schema_version' => 1,
        'event_id' => $eventId,
        'type' => $type,
        'application_id' => 'app-gct',
        'occurred_at' => '2026-12-07T10:00:00Z',
        'subject' => $subject,
    ], JSON_THROW_ON_ERROR);
    $timestamp = (string) time();

    return [
        'body' => $body,
        'headers' => [
            'X-Identity-Event-Id' => [$eventId],
            'X-Identity-Timestamp' => [$timestamp],
            'X-Identity-Signature' => ['v1='.hash_hmac('sha256', $eventId.'.'.$timestamp.'.'.$body, $secret)],
        ],
    ];
}

it('invalidates only the receiving consumer by default when invalidate_same_app_siblings is false', function (): void {
    Queue::fake();
    $identity = installMultiSurface(false);

    $adminSession = createSiblingSession($identity->consumer('admin')->context->bindingHash(), 'user-1');
    $vendorSession = createSiblingSession($identity->consumer('vendor')->context->bindingHash(), 'user-1');

    ['body' => $body, 'headers' => $headers] = signedSiblingEvent('grant.revoked', 'user-1', 'evt-default');
    $result = $identity->consumer('admin')->make(CallbackReceiver::class)->event($body, $headers);

    expect($result)->toBe(['duplicate' => false, 'affected' => 1])
        ->and($adminSession->fresh()->context_version)->toBe(5)
        ->and($adminSession->fresh()->snapshot)->toBeNull()
        ->and($adminSession->fresh()->application_context)->toBeNull()
        ->and($vendorSession->fresh()->context_version)->toBe(4)
        ->and($vendorSession->fresh()->snapshot)->not->toBeNull()
        ->and($vendorSession->fresh()->application_context)->not->toBeNull();
});

it('invalidates same-app sibling sessions on grant and profile events without touching other apps, origins, or duplicating sync', function (string $eventType): void {
    Queue::fake();
    $identity = installMultiSurface(true);

    $adminBinding = $identity->consumer('admin')->context->bindingHash();
    $vendorBinding = $identity->consumer('vendor')->context->bindingHash();
    $otherAppBinding = $identity->consumer('other_app')->context->bindingHash();
    $otherOriginBinding = $identity->consumer('other_origin')->context->bindingHash();

    $adminTarget = createSiblingSession($adminBinding, 'user-1');
    $vendorTarget = createSiblingSession($vendorBinding, 'user-1');
    $vendorOtherSubject = createSiblingSession($vendorBinding, 'user-2');
    $otherAppTarget = createSiblingSession($otherAppBinding, 'user-1');
    $otherOriginTarget = createSiblingSession($otherOriginBinding, 'user-1');

    ['body' => $body, 'headers' => $headers] = signedSiblingEvent($eventType, 'user-1', 'evt-'.str_replace('.', '-', $eventType));
    $result = $identity->consumer('admin')->make(CallbackReceiver::class)->event($body, $headers);

    expect($result)->toBe(['duplicate' => false, 'affected' => 2])
        ->and($adminTarget->fresh()->context_version)->toBe(5)
        ->and($adminTarget->fresh()->snapshot)->toBeNull()
        ->and($adminTarget->fresh()->application_context)->toBeNull()
        ->and($vendorTarget->fresh()->context_version)->toBe(5)
        ->and($vendorTarget->fresh()->snapshot)->toBeNull()
        ->and($vendorTarget->fresh()->application_context)->toBeNull()
        ->and($vendorOtherSubject->fresh()->context_version)->toBe(4)
        ->and($vendorOtherSubject->fresh()->snapshot)->not->toBeNull()
        ->and($otherAppTarget->fresh()->context_version)->toBe(4)
        ->and($otherAppTarget->fresh()->snapshot)->not->toBeNull()
        ->and($otherOriginTarget->fresh()->context_version)->toBe(4)
        ->and($otherOriginTarget->fresh()->snapshot)->not->toBeNull();

    $this->assertDatabaseCount('identity_user_sync_requests', 1);
    $this->assertDatabaseHas('identity_user_sync_requests', [
        'binding_hash' => $adminBinding,
        'subject' => 'user-1',
    ]);
    $this->assertDatabaseMissing('identity_user_sync_requests', [
        'binding_hash' => $vendorBinding,
    ]);
})->with(['grant.revoked', 'profile.invalidated']);

it('invalidates all subjects across same-app siblings on application-wide events and queues sync once', function (): void {
    Queue::fake();
    $identity = installMultiSurface(true);

    $adminBinding = $identity->consumer('admin')->context->bindingHash();
    $vendorBinding = $identity->consumer('vendor')->context->bindingHash();
    $otherAppBinding = $identity->consumer('other_app')->context->bindingHash();

    $adminSession = createSiblingSession($adminBinding, 'user-1');
    $vendorSession = createSiblingSession($vendorBinding, 'user-2');
    $otherAppSession = createSiblingSession($otherAppBinding, 'user-1');

    ['body' => $body, 'headers' => $headers] = signedSiblingEvent('entitlements.changed', null, 'evt-app-wide');
    $result = $identity->consumer('admin')->make(CallbackReceiver::class)->event($body, $headers);

    expect($result)->toBe(['duplicate' => false, 'affected' => 2])
        ->and($adminSession->fresh()->context_version)->toBe(5)
        ->and($vendorSession->fresh()->context_version)->toBe(5)
        ->and($otherAppSession->fresh()->context_version)->toBe(4);

    $this->assertDatabaseCount('identity_user_sync_requests', 1);
    $this->assertDatabaseHas('identity_user_sync_requests', [
        'binding_hash' => $adminBinding,
    ]);
});

it('keeps oidc backchannel logout strictly scoped to the target client binding even when sibling invalidation is enabled', function (): void {
    $identity = installMultiSurface(true);

    $adminBinding = $identity->consumer('admin')->context->bindingHash();
    $vendorBinding = $identity->consumer('vendor')->context->bindingHash();

    $adminSession = createSiblingSession($adminBinding, 'user-1', 'sid-shared');
    $vendorSession = createSiblingSession($vendorBinding, 'user-1', 'sid-shared');

    $result = $identity->consumer('admin')->make(CallbackRepository::class)->logout(
        ['jti' => 'logout-jti-1', 'sid' => 'sid-shared', 'sub' => 'user-1'],
        hash('sha256', 'logout-token-body'),
    );

    expect($result)->toBe(['duplicate' => false, 'affected' => 1])
        ->and($adminSession->fresh())->toBeNull()
        ->and($vendorSession->fresh())->not->toBeNull()
        ->and($vendorSession->fresh()->context_version)->toBe(4);
});

it('rejects non-boolean callbacks.invalidate_same_app_siblings configuration', function (mixed $invalid): void {
    $definition = config('identity');
    $definition['consumers']['one']['callbacks']['invalidate_same_app_siblings'] = $invalid;

    expect(fn () => new ConsumerRegistry($definition, 'sqlite', ['sqlite'], ['identity_tests'], ['identity_tests']))
        ->toThrow(IdentityException::class, 'invalid_identity_configuration');
})->with(['string' => 'yes', 'int' => 1, 'null' => null]);
