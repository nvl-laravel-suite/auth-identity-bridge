<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests\Services;

use IdentityPlatform\Laravel\Authorization\Principal;
use IdentityPlatform\Laravel\Services\ServiceTokenManager;
use IdentityPlatform\Laravel\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

/**
 * Verifies the 4-service M2M wiring pattern: outbound ServiceTokenManager / ServiceTargetHttp
 * attaching an Identity Platform bearer token, and inbound ApiCredential + ResourceVerifier
 * enforcing scopes on the receiving resource service.
 */
class ServiceToServiceWiringTest extends TestCase
{
    public function test_outbound_service_target_token_is_verified_by_inbound_api_credential_and_permission_middleware(): void
    {
        $notificationsAppId = '01955c6e-9f40-7b31-9a10-333333333333';
        $this->configure([
            'identity.consumers.one.application_id' => $notificationsAppId,
            'identity.consumers.one.resource' => [
                'client_id' => 'notifications-resource',
                'client_secret' => 'notifications-resource-secret',
            ],
            'identity.service_targets.notifications' => [
                'origin' => 'https://identity.test',
                'application_id' => $notificationsAppId,
                'base_url' => 'https://notifications.test/api',
                'client_id' => 'cp-worker',
                'client_secret' => 'cp-worker-secret',
                'scopes' => ['mail.send', 'mail.read'],
                'cache_store' => 'array',
                'http' => ['ca_bundle' => null, 'max_response_bytes' => 131072],
            ],
        ]);

        // Register stateless resource endpoints on the receiving `notifications` service
        Route::post('/api/v1/messages', static function (Request $request) {
            /** @var Principal $principal */
            $principal = $request->attributes->get('identity.principal');

            return response()->json([
                'accepted' => true,
                'service_client_id' => $principal->decision['service_client_id'] ?? null,
                'permissions' => $principal->permissions(),
            ], 202);
        })->middleware(['identity.credential:service_token', 'identity.permission:mail.send'])
            ->defaults('identity_consumer', 'one')
            ->defaults('identity_stateless', true);

        Route::post('/api/v1/admin/flush', static fn () => response()->json(['flushed' => true]))
            ->middleware(['identity.credential:service_token', 'identity.permission:mail.admin'])
            ->defaults('identity_consumer', 'one')
            ->defaults('identity_stateless', true);

        $issuedToken = 'svc-token-cp-to-notifications';
        $capturedOutboundAuth = null;

        Http::fake([
            // 1) Outbound `cp` acquires a scoped client_credentials token from Identity Platform
            'https://identity.test/api/service-auth/oauth2/token' => Http::response([
                'access_token' => $issuedToken,
                'token_type' => 'Bearer',
                'expires_in' => 120,
                'scope' => 'mail.send',
            ]),
            // 2) Outbound `ServiceTargetHttp` sends bearer token to `notifications`
            'https://notifications.test/api/v1/messages' => function ($outbound) use (&$capturedOutboundAuth) {
                $capturedOutboundAuth = $outbound->header('Authorization')[0] ?? null;

                return Http::response(['accepted' => true], 202);
            },
            // 3) Inbound `notifications` verifies the bearer token via ResourceVerifier
            'https://identity.test/api/service-auth/verify' => Http::response([
                'contract' => 'platform-service-decision.v1',
                'issuer' => 'https://identity.test/api/service-auth',
                'principal_kind' => 'service',
                'authentication_method' => 'oauth_client_credentials',
                'subject' => 'service:cp-worker',
                'credential_id' => 'cp-worker',
                'service_client_id' => 'cp-worker',
                'resource_client_id' => 'notifications-resource',
                'application_id' => $notificationsAppId,
                'audience' => 'urn:identity-platform:application:'.$notificationsAppId,
                'organization_id' => null,
                'permissions' => ['mail.send'],
                'credential_version' => 1,
                'service_version' => 1,
                'issued_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 1),
                'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 30),
                'assurance' => null,
                'delegation' => null,
            ]),
        ]);

        // Outbound call via ServiceTokenManager + ServiceTargetHttp
        $target = app(ServiceTokenManager::class)->target('notifications');
        $outboundReply = $target->request('v1/messages', [
            'method' => 'POST',
            'scopes' => ['mail.send'],
            'headers' => ['Content-Type' => 'application/json', 'Idempotency-Key' => 'msg-1'],
            'body' => json_encode(['to' => [['email' => 'customer@example.test']]], JSON_THROW_ON_ERROR),
        ]);

        self::assertSame(202, $outboundReply->getStatusCode());
        self::assertSame('Bearer '.$issuedToken, $capturedOutboundAuth);

        // Token can also be passed into nvl/mail-notification-bridge (cached under same scope)
        $bridgeToken = $target->token(['mail.send']);
        self::assertSame($issuedToken, $bridgeToken);

        // Inbound verification on `notifications` allows granted scope `mail.send`
        $this->withHeaders(['Authorization' => 'Bearer '.$bridgeToken])
            ->postJson('https://consumer.test/api/v1/messages')
            ->assertStatus(202)
            ->assertJson([
                'accepted' => true,
                'service_client_id' => 'cp-worker',
                'permissions' => ['mail.send'],
            ]);

        // Inbound verification denies ungranted scope `mail.admin` with 403
        $this->withHeaders(['Authorization' => 'Bearer '.$bridgeToken])
            ->postJson('https://consumer.test/api/v1/admin/flush')
            ->assertStatus(403);

        // Missing bearer header fails closed with 401
        $this->flushHeaders();
        $this->postJson('https://consumer.test/api/v1/messages')->assertStatus(401);
    }
}
