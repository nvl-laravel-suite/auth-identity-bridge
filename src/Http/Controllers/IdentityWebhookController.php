<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Controllers;

use IdentityPlatform\Laravel\Events\IdentityEventReceived;
use IdentityPlatform\Laravel\IdentityClient;
use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Optional webhook receivers for Identity Platform back-channel logout and signed events.
 *
 * Zero extra tables:
 * - Back-channel logout validates OIDC Back-Channel Logout 1.0 claims (`events`, no `nonce`)
 *   and deletes rows directly from Laravel's `sessions` table.
 * - Signed events match Identity Platform's `delivery-security.ts` exact wire contract:
 *   `X-Identity-Event-Id`, `X-Identity-Timestamp` (±300s replay window),
 *   `X-Identity-Signature: v1=<hmac-sha256>`, secret rotation, and Cache deduplication.
 */
final class IdentityWebhookController
{
    private const string BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    public function __construct(
        private readonly IdentityClient $client,
        private readonly IdentityUserSync $sync,
    ) {}

    /**
     * OIDC Back-Channel Logout 1.0: verify `logout_token` JWT and revoke the user's Laravel sessions.
     */
    public function backchannelLogout(Request $request): JsonResponse
    {
        $logoutToken = $request->input('logout_token');
        if (! is_string($logoutToken) || $logoutToken === '') {
            return response()->json(['error' => 'missing_logout_token'], 400);
        }

        try {
            $claims = $this->client->verifyJwt($logoutToken, requireApplicationClaim: false, request: $request);
        } catch (Throwable $e) {
            Log::warning('identity.backchannel_logout_invalid', ['message' => $e->getMessage()]);

            return response()->json(['error' => 'invalid_logout_token'], 400);
        }

        // OIDC Back-Channel Logout 1.0 §2.4: MUST contain logout event, MUST NOT contain `nonce`,
        // and MUST identify the subject (`sub`) or session (`sid`).
        $events = $claims['events'] ?? null;
        $hasLogoutEvent = is_array($events) && array_key_exists(self::BACKCHANNEL_LOGOUT_EVENT, $events);
        $hasNonce = array_key_exists('nonce', $claims);
        $subject = is_string($claims['sub'] ?? null) && $claims['sub'] !== '' ? $claims['sub'] : null;
        $sid = is_string($claims['sid'] ?? null) && $claims['sid'] !== '' ? $claims['sid'] : null;

        if (! $hasLogoutEvent || $hasNonce || ($subject === null && $sid === null)) {
            return response()->json(['error' => 'invalid_logout_token'], 400);
        }

        if ($subject === null) {
            return response()->json(['error' => 'unsupported_sid_only_logout'], 400);
        }

        $user = $this->sync->findBySubject($subject);

        if ($user !== null && config('session.driver') === 'database') {
            $sessionConnection = config('session.connection');
            $sessionTable = config('session.table', 'sessions');
            $db = is_string($sessionConnection) && $sessionConnection !== ''
                ? DB::connection($sessionConnection)
                : DB::connection();
            $db->table(is_string($sessionTable) && $sessionTable !== '' ? $sessionTable : 'sessions')
                ->where('user_id', $user->getKey())
                ->delete();
        }

        return response()->json(['ok' => true])->header('Cache-Control', 'no-store');
    }

    /**
     * Signed Identity Platform event receiver (`POST /identity/events`).
     *
     * Matches `identity-platform/apps/identity/src/server/delivery-security.ts`:
     *   HMAC-SHA256(secret, "{$eventId}.{$timestamp}.{$rawBody}") -> "v1=<64-hex>"
     */
    public function events(Request $request): JsonResponse
    {
        $secretRaw = config('identity.webhook_secret', '');
        $secret = is_string($secretRaw) ? $secretRaw : '';
        if ($secret === '') {
            return response()->json(['error' => 'webhook_not_configured'], 503);
        }

        $eventId = (string) $request->header('X-Identity-Event-Id', '');
        $timestamp = (string) $request->header('X-Identity-Timestamp', '');
        $signature = (string) $request->header('X-Identity-Signature', '');
        $rawBody = $request->getContent();

        if (
            preg_match('/^[A-Za-z0-9_-]{1,128}$/', $eventId) !== 1
            || preg_match('/^[0-9]{1,12}$/', $timestamp) !== 1
            || preg_match('/^v1=[a-f0-9]{64}$/', $signature) !== 1
            || abs(time() - (int) $timestamp) > 300
        ) {
            return response()->json(['error' => 'invalid_signature'], 401);
        }

        $previousSecret = config('identity.webhook_previous_secret');
        $secrets = [$secret];
        if (is_string($previousSecret) && $previousSecret !== '') {
            $secrets[] = $previousSecret;
        }

        $signedPayload = "{$eventId}.{$timestamp}.{$rawBody}";
        $matched = false;
        foreach ($secrets as $candidate) {
            $expected = 'v1='.hash_hmac('sha256', $signedPayload, $candidate);
            if (hash_equals($expected, $signature)) {
                $matched = true;
            }
        }

        if (! $matched) {
            return response()->json(['error' => 'invalid_signature'], 401);
        }

        // Idempotent deduplication in Laravel Cache (zero extra DB tables).
        $dedupeKey = 'identity.webhook.event.'.$eventId;
        if (! Cache::add($dedupeKey, 1, now()->addHours(24))) {
            return response()->json(['received' => true, 'duplicate' => true]);
        }

        $decoded = json_decode($rawBody, true);
        /** @var array<string, mixed> $payload */
        $payload = is_array($decoded) ? $decoded : [];
        $rawType = $payload['type'] ?? $payload['event'] ?? 'unknown';
        $eventType = is_string($rawType) && $rawType !== '' ? $rawType : 'unknown';

        try {
            IdentityEventReceived::dispatch($eventType, $payload);
        } catch (Throwable $e) {
            Cache::forget($dedupeKey);

            throw $e;
        }

        return response()->json(['received' => true]);
    }
}
