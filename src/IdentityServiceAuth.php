<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use SensitiveParameter;

/**
 * Service-to-service (M2M) OAuth2 client credentials and token/machine-key verification.
 *
 * Matches Identity Platform's exact `/api/service-auth/*` wire contract:
 * - Outbound `POST /api/service-auth/oauth2/token` sends `grant_type=client_credentials`,
 *   `resource=urn:identity-platform:application:<target_app_id>`, and `scope=...`.
 * - Inbound `POST /api/service-auth/verify` (or `/verify-key` for `idp_mk_*` machine keys)
 *   sends `{ token, audience }` (or `{ key, audience }`) using this app's ResourceClient credentials.
 *
 * Outbound: `app(IdentityServiceAuth::class)->http('mss', ['tasks.create'])->post('/api/internal/tasks', $data)`
 * Inbound:  `Route::post('/api/internal/tasks', ...)->middleware('identity.service:tasks.create')`
 *
 * @api
 */
final class IdentityServiceAuth
{
    public function __construct(
        private readonly IdentityClient $client,
    ) {}

    /**
     * Build the Identity Platform application audience URN (`urn:identity-platform:application:<id>`).
     */
    public function audience(?string $applicationId = null): string
    {
        $id = $applicationId !== null && $applicationId !== ''
            ? $applicationId
            : $this->client->applicationId();

        if ($id === '') {
            throw new RuntimeException('Identity Platform application_id is required to construct service audience.');
        }

        return 'urn:identity-platform:application:'.$id;
    }

    /**
     * Fetch (and cache in Laravel Cache) a short-lived M2M access token for a configured target service.
     *
     * @param  list<string>  $scopes  Defaults to the target service's configured scopes
     *
     * @throws RequestException
     */
    public function token(string $service, array $scopes = []): string
    {
        $target = $this->serviceConfig($service);
        $resolvedScopes = $scopes !== [] ? $scopes : $target['scopes'];
        sort($resolvedScopes);

        $scopeString = implode(' ', $resolvedScopes);
        $resource = $target['audience'];
        $cacheKey = 'identity.service_token.'.md5($service.'|'.$target['client_id'].'|'.$resource.'|'.$scopeString);

        $cached = Cache::get($cacheKey);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }

        /** @var array{access_token?: string, expires_in?: int} $response */
        $response = $this->client->http()
            ->asForm()
            ->withBasicAuth($target['client_id'], $target['client_secret'])
            ->post('/api/service-auth/oauth2/token', array_filter([
                'grant_type' => 'client_credentials',
                'resource' => $resource !== '' ? $resource : null,
                'scope' => $scopeString !== '' ? $scopeString : null,
            ]))
            ->throw()
            ->json();

        $token = $response['access_token'] ?? null;
        if (! is_string($token) || $token === '') {
            throw new RuntimeException("Identity Platform did not return an access_token for service [{$service}].");
        }

        $ttl = max(15, ((int) ($response['expires_in'] ?? 300)) - 30);
        Cache::put($cacheKey, $token, now()->addSeconds($ttl));

        return $token;
    }

    /**
     * Build a pre-authenticated Laravel `PendingRequest` targeting a sibling service (e.g. `mss`, `cp`, `notifications`).
     *
     * @param  list<string>  $scopes
     */
    public function http(string $service, array $scopes = []): PendingRequest
    {
        $target = $this->serviceConfig($service);
        $token = $this->token($service, $scopes);
        $caBundle = config('identity.http.ca_bundle');

        $timeout = config('identity.http.timeout', 10);

        return Http::baseUrl($target['base_url'])
            ->withToken($token)
            ->acceptJson()
            ->timeout(is_numeric($timeout) ? (int) $timeout : 10)
            ->withOptions([
                'verify' => is_string($caBundle) && $caBundle !== '' ? $caBundle : true,
            ]);
    }

    /**
     * Verify an incoming Bearer M2M token (OAuth2 JWT or `idp_mk_` machine key) via Identity Platform.
     *
     * Safe reads may reuse a short-lived Cache entry (`identity.service_verify_cache_seconds`,
     * capped by remote `expires_at`); state-changing writes pass `$fresh = true` to verify live.
     *
     * @param  list<string>  $requiredPermissions
     * @return array<string, mixed> Verified `platform-service-decision.v1` payload
     */
    public function verify(#[SensitiveParameter] string $bearerToken, array $requiredPermissions = [], bool $fresh = true): array
    {
        $clientIdRaw = config('identity.resource.client_id', '');
        $clientSecretRaw = config('identity.resource.client_secret', '');
        $clientId = is_string($clientIdRaw) ? $clientIdRaw : '';
        $clientSecret = is_string($clientSecretRaw) ? $clientSecretRaw : '';

        if ($clientId === '' || $clientSecret === '') {
            throw new RuntimeException('Identity resource verifier credentials are not configured.');
        }

        $audience = $this->audience();
        $cacheSecondsRaw = config('identity.service_verify_cache_seconds', 15);
        $cacheSeconds = max(0, is_numeric($cacheSecondsRaw) ? (int) $cacheSecondsRaw : 15);
        $cacheKey = 'identity.service_verify.'.hash('sha256', $bearerToken.'|'.$audience);

        /** @var array<string, mixed>|null $decision */
        $decision = null;
        if (! $fresh && $cacheSeconds > 0) {
            $cached = Cache::get($cacheKey);
            if (is_array($cached)) {
                /** @var array<string, mixed> $cached */
                $decision = $cached;
            }
        }

        if ($decision === null) {
            $isMachineKey = str_starts_with($bearerToken, 'idp_mk_');

            $response = $this->client->http()
                ->withBasicAuth($clientId, $clientSecret)
                ->post(
                    $isMachineKey ? '/api/service-auth/verify-key' : '/api/service-auth/verify',
                    $isMachineKey
                        ? ['key' => $bearerToken, 'audience' => $audience]
                        : ['token' => $bearerToken, 'audience' => $audience],
                );

            if (! $response->successful()) {
                Cache::forget($cacheKey);
                throw new RuntimeException('Service token verification rejected.', 401);
            }

            /** @var array<string, mixed> $decision */
            $decision = $response->json() ?? [];

            if ($cacheSeconds > 0) {
                $ttl = $cacheSeconds;
                if (is_string($decision['expires_at'] ?? null) && $decision['expires_at'] !== '') {
                    try {
                        $remaining = Carbon::parse($decision['expires_at'])->getTimestamp() - time();
                        $ttl = min($ttl, max(0, $remaining));
                    } catch (\Throwable) {
                        // Keep configured short TTL.
                    }
                }
                if ($ttl > 0) {
                    Cache::put($cacheKey, $decision, now()->addSeconds($ttl));
                }
            }
        }

        if (($decision['application_id'] ?? null) !== $this->client->applicationId()) {
            throw new RuntimeException('Service token application mismatch.', 403);
        }

        if (isset($decision['audience']) && $decision['audience'] !== $audience) {
            throw new RuntimeException('Service token audience mismatch.', 403);
        }

        /** @var list<string> $granted */
        $granted = is_array($decision['permissions'] ?? null) ? $decision['permissions'] : [];
        foreach ($requiredPermissions as $permission) {
            if (! in_array($permission, $granted, true)) {
                throw new RuntimeException("Missing required service permission: {$permission}", 403);
            }
        }

        return $decision;
    }

    /**
     * @return array{base_url: string, audience: string, client_id: string, client_secret: string, scopes: list<string>}
     */
    private function serviceConfig(string $service): array
    {
        $cfg = config("identity.services.{$service}");
        if (! is_array($cfg)) {
            throw new RuntimeException("Identity service target [{$service}] is not configured.");
        }

        $clientId = $cfg['client_id'] ?? null;
        $clientSecret = $cfg['client_secret'] ?? null;
        if (! is_string($clientId) || $clientId === '' || ! is_string($clientSecret) || $clientSecret === '') {
            throw new RuntimeException("Identity service target [{$service}] is not configured.");
        }

        $audience = '';
        if (is_string($cfg['audience'] ?? null) && $cfg['audience'] !== '') {
            $audience = $cfg['audience'];
        } elseif (is_string($cfg['application_id'] ?? null) && $cfg['application_id'] !== '') {
            $audience = $this->audience($cfg['application_id']);
        }

        $baseUrl = is_string($cfg['base_url'] ?? null) ? rtrim($cfg['base_url'], '/') : '';
        $scopes = is_array($cfg['scopes'] ?? null)
            ? array_values(array_filter($cfg['scopes'], static fn (mixed $v): bool => is_string($v) && $v !== ''))
            : [];

        return [
            'base_url' => $baseUrl,
            'audience' => $audience,
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
            'scopes' => $scopes,
        ];
    }
}
