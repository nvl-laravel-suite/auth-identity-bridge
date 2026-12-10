<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use RuntimeException;
use SensitiveParameter;

/**
 * Thin, idiomatic Laravel OIDC + REST API client for Identity Platform.
 *
 * Uses Laravel's native `Http`, `Cache`, and `session()` primitives with zero
 * extra database tables. Provides typed helpers for every Identity Platform API
 * (OIDC, Self, Users, Profiles, Metadata, Access/Grants, Roles, Permissions,
 * Invitations, Step-Up, Delegations, Sync & Import) plus open `consumerApi()`
 * and `syncApi()` escape hatches for full freedom of API interaction.
 *
 * @api
 */
final class IdentityClient
{
    public function isEnabled(): bool
    {
        $cfg = $this->consumer();

        return (bool) config('identity.enabled', false)
            && $this->origin() !== ''
            && $cfg['client_id'] !== '';
    }

    /**
     * Determine whether Identity Platform login is active for the current HTTP host.
     */
    public function isEnabledForRequest(Request $request): bool
    {
        if (! (bool) config('identity.enabled', false) || $this->origin() === '') {
            return false;
        }

        $cfg = $this->consumer($request);
        if ($cfg['client_id'] === '') {
            return false;
        }

        /** @var list<string> $hosts */
        $hosts = config('identity.hosts', []);

        return $hosts === [] || in_array($request->getHost(), $hosts, true);
    }

    /**
     * Resolve effective OIDC client coordinates for the active (or given) HTTP host.
     *
     * @return array{
     *     name: string,
     *     application_id: string,
     *     client_id: string,
     *     client_secret: string,
     *     redirect_uri: string,
     *     logout_redirect_uri: string,
     *     post_login_route: string,
     *     login_route: string
     * }
     */
    public function consumer(?Request $request = null): array
    {
        $host = $request?->getHost();
        if ($host === null && app()->bound('request')) {
            $host = request()->getHost();
        }

        /** @var array<string, array<string, mixed>> $consumers */
        $consumers = config('identity.consumers', []);
        $override = is_string($host) && isset($consumers[$host])
            ? $consumers[$host]
            : [];

        return [
            'name' => $this->asString($override['name'] ?? null, 'default'),
            'application_id' => $this->asString($override['application_id'] ?? config('identity.application_id', '')),
            'client_id' => $this->asString($override['client_id'] ?? config('identity.client_id', '')),
            'client_secret' => $this->asString($override['client_secret'] ?? config('identity.client_secret', '')),
            'redirect_uri' => $this->asString($override['redirect_uri'] ?? config('identity.redirect_uri', '')),
            'logout_redirect_uri' => $this->asString($override['logout_redirect_uri'] ?? config('identity.logout_redirect_uri', '')),
            'post_login_route' => $this->asString($override['post_login_route'] ?? config('identity.post_login_route', 'dashboard'), 'dashboard'),
            'login_route' => $this->asString($override['login_route'] ?? config('identity.login_route', 'login'), 'login'),
        ];
    }

    /**
     * Resolve OIDC client coordinates by configured consumer name (`default`, `vendor`, etc.).
     *
     * @return array{
     *     name: string,
     *     application_id: string,
     *     client_id: string,
     *     client_secret: string,
     *     redirect_uri: string,
     *     logout_redirect_uri: string,
     *     post_login_route: string,
     *     login_route: string
     * }
     */
    public function consumerByName(string $name = 'default'): array
    {
        if ($name === '' || $name === 'default') {
            return [
                'name' => 'default',
                'application_id' => $this->asString(config('identity.application_id', '')),
                'client_id' => $this->asString(config('identity.client_id', '')),
                'client_secret' => $this->asString(config('identity.client_secret', '')),
                'redirect_uri' => $this->asString(config('identity.redirect_uri', '')),
                'logout_redirect_uri' => $this->asString(config('identity.logout_redirect_uri', '')),
                'post_login_route' => $this->asString(config('identity.post_login_route', 'dashboard'), 'dashboard'),
                'login_route' => $this->asString(config('identity.login_route', 'login'), 'login'),
            ];
        }

        /** @var array<string, array<string, mixed>> $consumers */
        $consumers = config('identity.consumers', []);
        foreach ($consumers as $override) {
            if (($override['name'] ?? null) === $name) {
                return [
                    'name' => $name,
                    'application_id' => $this->asString($override['application_id'] ?? config('identity.application_id', '')),
                    'client_id' => $this->asString($override['client_id'] ?? config('identity.client_id', '')),
                    'client_secret' => $this->asString($override['client_secret'] ?? config('identity.client_secret', '')),
                    'redirect_uri' => $this->asString($override['redirect_uri'] ?? config('identity.redirect_uri', '')),
                    'logout_redirect_uri' => $this->asString($override['logout_redirect_uri'] ?? config('identity.logout_redirect_uri', '')),
                    'post_login_route' => $this->asString($override['post_login_route'] ?? config('identity.post_login_route', 'dashboard'), 'dashboard'),
                    'login_route' => $this->asString($override['login_route'] ?? config('identity.login_route', 'login'), 'login'),
                ];
            }
        }

        throw new RuntimeException("Unknown Identity Platform consumer profile [{$name}].");
    }

    public function origin(): string
    {
        return rtrim($this->asString(config('identity.origin', '')), '/');
    }

    public function issuer(): string
    {
        return $this->origin().'/api/auth';
    }

    public function applicationId(?Request $request = null): string
    {
        return $this->consumer($request)['application_id'];
    }

    /**
     * Central Identity Platform self-service URLs.
     *
     * @return array{applications: string, profile: string, security: string, sessions: string}|null
     */
    public function accountUrls(): ?array
    {
        if (! $this->isEnabled()) {
            return null;
        }

        $origin = $this->origin();

        return [
            'applications' => $origin.'/account/applications',
            'profile' => $origin.'/account/profile',
            'security' => $origin.'/account/security',
            'sessions' => $origin.'/account/sessions',
        ];
    }

    /**
     * Central Identity Platform admin URLs.
     *
     * @return array{people: string, applications: string, audit: string}|null
     */
    public function adminUrls(): ?array
    {
        if (! $this->isEnabled()) {
            return null;
        }

        $origin = $this->origin();

        return [
            'people' => $origin.'/admin/people',
            'applications' => $origin.'/admin/applications',
            'audit' => $origin.'/admin/audit',
        ];
    }

    // -------------------------------------------------------------------------
    // OIDC Browser Auth
    // -------------------------------------------------------------------------

    /**
     * Build the OIDC authorization redirect URL (Authorization Code + PKCE S256).
     */
    public function authorizationUrl(string $state, string $nonce, string $codeChallenge, ?Request $request = null): string
    {
        $cfg = $this->consumer($request);
        /** @var list<string> $scopes */
        $scopes = config('identity.scopes', ['openid', 'profile', 'email']);

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $cfg['client_id'],
            'redirect_uri' => $cfg['redirect_uri'],
            'scope' => implode(' ', $scopes),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        return $this->origin().'/api/auth/oauth2/authorize?'.$query;
    }

    /**
     * Exchange an OIDC authorization code + PKCE verifier for tokens.
     *
     * @return array{access_token: string, id_token: string, token_type?: string, expires_in?: int, refresh_token?: string}
     *
     * @throws RequestException
     */
    public function exchangeCode(#[SensitiveParameter] string $code, #[SensitiveParameter] string $codeVerifier, ?Request $request = null): array
    {
        $cfg = $this->consumer($request);

        /** @var array{access_token: string, id_token: string, token_type?: string, expires_in?: int, refresh_token?: string} $data */
        $data = $this->http()
            ->asForm()
            ->withBasicAuth($cfg['client_id'], $cfg['client_secret'])
            ->post('/api/auth/oauth2/token', [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $cfg['redirect_uri'],
                'code_verifier' => $codeVerifier,
            ])
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Exchange a refresh token for a fresh access token (and rotated refresh/id tokens when issued).
     *
     * @return array{access_token: string, token_type?: string, expires_in?: int, refresh_token?: string, id_token?: string}
     *
     * @throws RequestException
     */
    public function refreshToken(#[SensitiveParameter] string $refreshToken, ?Request $request = null): array
    {
        $cfg = $this->consumer($request);

        /** @var array{access_token: string, token_type?: string, expires_in?: int, refresh_token?: string, id_token?: string} $data */
        $data = $this->http()
            ->asForm()
            ->withBasicAuth($cfg['client_id'], $cfg['client_secret'])
            ->post('/api/auth/oauth2/token', [
                'grant_type' => 'refresh_token',
                'refresh_token' => $refreshToken,
            ])
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Fetch OIDC userinfo claims for an access token.
     *
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function userinfo(#[SensitiveParameter] string $accessToken): array
    {
        /** @var array<string, mixed> $data */
        $data = $this->http()
            ->withToken($accessToken)
            ->get('/api/auth/oauth2/userinfo')
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Verify an EdDSA (Ed25519) JWT against Identity Platform's cached JWKS and validate standard claims.
     *
     * @return array<string, mixed> Verified JWT payload claims
     */
    public function verifyJwt(#[SensitiveParameter] string $jwt, ?string $expectedNonce = null, bool $requireApplicationClaim = true, ?Request $request = null): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new RuntimeException('Malformed JWT structure.');
        }

        [$encodedHeader, $encodedPayload, $encodedSignature] = $parts;
        $header = json_decode($this->base64UrlDecode($encodedHeader), true);
        $claims = json_decode($this->base64UrlDecode($encodedPayload), true);

        if (! is_array($header) || ! is_array($claims)) {
            throw new RuntimeException('Invalid JWT JSON encoding.');
        }

        $alg = $header['alg'] ?? null;
        $kid = $header['kid'] ?? null;
        if ($alg !== 'EdDSA') {
            $algLabel = is_string($alg) ? $alg : get_debug_type($alg);
            throw new RuntimeException("Unsupported JWT algorithm: {$algLabel}");
        }

        $key = $this->findJwk(is_string($kid) ? $kid : null);
        if ($key === null || ($key['kty'] ?? null) !== 'OKP' || ($key['crv'] ?? null) !== 'Ed25519' || ! is_string($key['x'] ?? null)) {
            throw new RuntimeException('Matching Ed25519 signing key not found in JWKS.');
        }

        $signature = $this->base64UrlDecode($encodedSignature);
        $publicKey = $this->base64UrlDecode($key['x']);
        $signingInput = $encodedHeader.'.'.$encodedPayload;

        if (
            strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || ! sodium_crypto_sign_verify_detached($signature, $signingInput, $publicKey)
        ) {
            throw new RuntimeException('JWT signature verification failed.');
        }

        $skew = max(0, $this->asInt(config('identity.clock_skew_seconds', 10), 10));
        $now = time();

        if (($claims['iss'] ?? null) !== $this->issuer()) {
            throw new RuntimeException('JWT issuer mismatch.');
        }

        $cfg = $this->consumer($request);
        $aud = $claims['aud'] ?? null;
        $clientId = $cfg['client_id'];
        $audValid = $aud === $clientId || (is_array($aud) && in_array($clientId, $aud, true));
        if (! $audValid) {
            throw new RuntimeException('JWT audience mismatch.');
        }

        if (! isset($claims['exp']) || ! is_numeric($claims['exp']) || (int) $claims['exp'] + $skew < $now) {
            throw new RuntimeException('JWT is expired.');
        }

        if (isset($claims['nbf']) && is_numeric($claims['nbf']) && (int) $claims['nbf'] - $skew > $now) {
            throw new RuntimeException('JWT is not yet valid.');
        }

        if ($expectedNonce !== null && ($claims['nonce'] ?? null) !== $expectedNonce) {
            throw new RuntimeException('JWT nonce mismatch.');
        }

        if ($requireApplicationClaim && $cfg['application_id'] !== '') {
            $appClaim = $claims['urn:identity-platform:application'] ?? null;
            if ($appClaim !== $cfg['application_id']) {
                throw new RuntimeException('JWT application claim mismatch.');
            }
        }

        /** @var array<string, mixed> $claims */
        return $claims;
    }

    /**
     * Build the central Identity Platform end-session (logout) URL.
     */
    public function endSessionUrl(#[SensitiveParameter] ?string $idTokenHint = null, ?string $state = null, ?Request $request = null): string
    {
        $cfg = $this->consumer($request);

        $params = array_filter([
            'client_id' => $cfg['client_id'],
            'post_logout_redirect_uri' => $cfg['logout_redirect_uri'],
            'id_token_hint' => $idTokenHint,
            'state' => $state,
        ], static fn (?string $v): bool => $v !== null && $v !== '');

        return $this->origin().'/api/auth/oauth2/end-session?'.http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    // -------------------------------------------------------------------------
    // Authorization Contexts & Live Snapshots
    // -------------------------------------------------------------------------

    /**
     * List available org/role contexts for the authenticated user's access token.
     *
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function contexts(#[SensitiveParameter] ?string $accessToken = null): array
    {
        $token = $this->resolveAccessToken($accessToken);

        /** @var array<string, mixed> $data */
        $data = $this->clientHttp()
            ->timeout($this->asInt(config('identity.http.authz_timeout', 5), 5))
            ->post('/api/authorization/contexts', ['token' => $token])
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Fetch a live authorization snapshot (roles, permissions, org) for a context selection.
     *
     * @param  array{organizationId?: string, roleId?: string}  $selection
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function snapshot(#[SensitiveParameter] ?string $accessToken = null, array $selection = []): array
    {
        $token = $this->resolveAccessToken($accessToken);

        /** @var array<string, mixed> $data */
        $data = $this->clientHttp()
            ->timeout($this->asInt(config('identity.http.authz_timeout', 5), 5))
            ->post('/api/authorization/snapshot', ['token' => $token, ...$selection])
            ->throw()
            ->json();

        return $data;
    }

    // -------------------------------------------------------------------------
    // Consumer API v1 (Strict `{token, organizationId?, roleId?, input}` Envelope)
    // -------------------------------------------------------------------------

    /**
     * Call any Identity Platform Consumer v1 actor endpoint directly.
     *
     * Sends the strict `consumerEnvelopeSchema` envelope:
     * `{ token, organizationId?, roleId?, input }` (with `input` serialized as JSON object `{}`).
     * When `$accessToken` is omitted, defaults to the current web session's token and active context.
     * Returns the full decoded JSON response (`data` holds the operation result).
     *
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function consumerApi(
        string $endpoint,
        array $input = [],
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $organizationId = null,
        ?string $roleId = null,
        ?string $consumerName = null,
    ): array {
        $usingSession = $accessToken === null;
        $token = $this->resolveAccessToken($accessToken);

        $orgId = $organizationId ?? ($usingSession ? $this->sessionString('identity.authz.organization_id') : null);
        $selectedRoleId = $roleId ?? ($usingSession ? $this->sessionString('identity.authz.role_id') : null);

        $body = ['token' => $token];
        if ($orgId !== null && $orgId !== '') {
            $body['organizationId'] = $orgId;
        }
        if ($selectedRoleId !== null && $selectedRoleId !== '') {
            $body['roleId'] = $selectedRoleId;
        }
        $body['input'] = $input === [] ? (object) [] : $input;

        /** @var array<string, mixed> $data */
        $data = $this->clientHttp($consumerName)
            ->post('/api/consumer/v1/'.ltrim($endpoint, '/'), $body)
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Call a client-authenticated Consumer v1 outcome endpoint (`{ input }`, no actor token).
     *
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function consumerOutcomeApi(string $endpoint, array $input): array
    {
        /** @var array<string, mixed> $data */
        $data = $this->clientHttp()
            ->post('/api/consumer/v1/'.ltrim($endpoint, '/'), [
                'input' => $input === [] ? (object) [] : $input,
            ])
            ->throw()
            ->json();

        return $data;
    }

    // -- Self -----------------------------------------------------------------

    /** @return array<string, mixed> */
    public function selfRead(#[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('self/read', [], $accessToken);
    }

    /**
     * Update the authenticated user's own central profile (`profile.update`).
     * Automatically injects an `idempotencyKey` if omitted.
     *
     * @param  array<string, mixed>  $input  Includes `expectedVersion` and editable profile fields
     * @return array<string, mixed>
     */
    public function selfUpdateProfile(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('self/profile', $this->withIdempotencyKey($input), $accessToken);
    }

    // -- Users, Profiles & Metadata -------------------------------------------

    /**
     * Query users in this application directory (`q`, `cursor`, `limit`, etc.).
     *
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function queryUsers(array $input = [], #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('app/users/query', $input, $accessToken);
    }

    /** @return array<string, mixed> */
    public function readUser(string $userId, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('app/users/read', ['userId' => $userId], $accessToken);
    }

    /** @return array<string, mixed> */
    public function getProfile(string $userId, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('app/users/profile/read', ['userId' => $userId], $accessToken);
    }

    /**
     * @param  array<string, mixed>  $changes
     * @return array<string, mixed>
     */
    public function updateProfile(
        string $userId,
        int $expectedVersion,
        array $changes,
        string $reason,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
    ): array {
        return $this->consumerApi('app/users/profile/update', [
            'userId' => $userId,
            'expectedVersion' => $expectedVersion,
            'changes' => $changes,
            'reason' => $reason,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ], $accessToken);
    }

    /** @return array<string, mixed> */
    public function getMetadata(string $userId, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('app/users/metadata/read', ['userId' => $userId], $accessToken);
    }

    /**
     * @param  array<string, mixed>  $changes
     * @return array<string, mixed>
     */
    public function updateMetadata(
        string $userId,
        int $expectedVersion,
        array $changes,
        string $reason,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
    ): array {
        return $this->consumerApi('app/users/metadata/update', [
            'userId' => $userId,
            'expectedVersion' => $expectedVersion,
            'changes' => $changes,
            'reason' => $reason,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ], $accessToken);
    }

    /**
     * Trigger Identity Platform's native password-reset / account-recovery email for a member
     * (`POST /api/consumer/v1/app/users/recovery/send`, capability `users.recovery.trigger`).
     *
     * @return array<string, mixed>
     */
    public function sendUserRecovery(
        string $userId,
        string $reason,
        ?string $returnTo = null,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $consumerName = null,
    ): array {
        $input = [
            'userId' => $userId,
            'reason' => $reason,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ];

        if ($returnTo !== null && $returnTo !== '') {
            $input['returnTo'] = $returnTo;
        }

        return $this->consumerApi('app/users/recovery/send', $input, $accessToken, consumerName: $consumerName);
    }

    /**
     * Resend Identity Platform's native email-verification email for an unverified member
     * (`POST /api/consumer/v1/app/users/verification/send`, capability `users.recovery.trigger`).
     *
     * @return array<string, mixed>
     */
    public function sendUserVerification(
        string $userId,
        ?string $reason = null,
        ?string $returnTo = null,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $consumerName = null,
    ): array {
        $input = [
            'userId' => $userId,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ];

        if ($reason !== null && $reason !== '') {
            $input['reason'] = $reason;
        }

        if ($returnTo !== null && $returnTo !== '') {
            $input['returnTo'] = $returnTo;
        }

        return $this->consumerApi('app/users/verification/send', $input, $accessToken, consumerName: $consumerName);
    }

    /**
     * Initiate a verified email change for a member in Identity Platform
     * (`POST /api/consumer/v1/app/users/email-change/request`, capability `users.recovery.trigger`).
     *
     * @return array<string, mixed>
     */
    public function requestUserEmailChange(
        string $userId,
        string $newEmail,
        int $expectedVersion,
        string $reason,
        ?string $returnTo = null,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $consumerName = null,
    ): array {
        $input = [
            'userId' => $userId,
            'newEmail' => mb_strtolower(trim($newEmail)),
            'expectedVersion' => $expectedVersion,
            'reason' => $reason,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ];

        if ($returnTo !== null && $returnTo !== '') {
            $input['returnTo'] = $returnTo;
        }

        return $this->consumerApi('app/users/email-change/request', $input, $accessToken, consumerName: $consumerName);
    }

    // -- Access Grants, Roles & Permissions -----------------------------------

    /** @return array<string, mixed> */
    public function readAccess(string $userId, #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/access/read', ['userId' => $userId], $accessToken, consumerName: $consumerName);
    }

    /**
     * Assign or update a user's application grant and roles (`access.save`).
     * Automatically injects an `idempotencyKey` if omitted.
     *
     * @param  array<string, mixed>  $input  `{ userId, expectedVersion, status, roles, allow, deny, idempotencyKey? }`
     * @return array<string, mixed>
     */
    public function saveAccess(array $input, #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/access/save', $this->withIdempotencyKey($input), $accessToken, consumerName: $consumerName);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function listRoles(array $input = [], #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/roles/read', $input, $accessToken, consumerName: $consumerName);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function roleOptions(array $input = [], #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/roles/options', $input, $accessToken, consumerName: $consumerName);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function permissionOptions(array $input = [], #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/permissions/options', $input, $accessToken, consumerName: $consumerName);
    }

    /**
     * Create or update a role and its permissions (`roles.save`).
     * Automatically injects an `idempotencyKey` if omitted.
     *
     * @param  array<string, mixed>  $input  `{ key, name, permissions, expectedVersion, idempotencyKey? }`
     * @return array<string, mixed>
     */
    public function saveRole(array $input, #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/roles/save', $this->withIdempotencyKey($input), $accessToken, consumerName: $consumerName);
    }

    // -- Invitations ----------------------------------------------------------

    /**
     * Query invitations for this application (`invitations.query`: `q`, `cursor`, `limit`).
     *
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function listInvitations(array $input = [], #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/invitations/query', $input, $accessToken, consumerName: $consumerName);
    }

    /**
     * Look up a single invitation in O(1) (includes `acceptedSubjectId` once accepted).
     *
     * @return array<string, mixed>
     */
    public function readInvitation(string $invitationId, #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/invitations/read', ['invitationId' => $invitationId], $accessToken, consumerName: $consumerName);
    }

    /**
     * Create an application invitation (`invitations.create`: `{ email, roles, metadata?, expiresInHours?, idempotencyKey? }`).
     *
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function createInvitation(array $input, #[SensitiveParameter] ?string $accessToken = null, ?string $consumerName = null): array
    {
        return $this->consumerApi('app/invitations/create', $this->withIdempotencyKey($input), $accessToken, consumerName: $consumerName);
    }

    /**
     * Resend an existing pending invitation (`invitations.resend`: `{ invitationId, expectedVersion, idempotencyKey }`).
     *
     * @return array<string, mixed>
     */
    public function resendInvitation(
        string $invitationId,
        int $expectedVersion,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $consumerName = null,
    ): array {
        return $this->consumerApi('app/invitations/resend', [
            'invitationId' => $invitationId,
            'expectedVersion' => $expectedVersion,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ], $accessToken, consumerName: $consumerName);
    }

    /**
     * Revoke a pending invitation (`invitations.revoke`: `{ invitationId, expectedVersion, idempotencyKey }`).
     *
     * @return array<string, mixed>
     */
    public function revokeInvitation(
        string $invitationId,
        int $expectedVersion,
        ?string $idempotencyKey = null,
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $consumerName = null,
    ): array {
        return $this->consumerApi('app/invitations/revoke', [
            'invitationId' => $invitationId,
            'expectedVersion' => $expectedVersion,
            'idempotencyKey' => $idempotencyKey ?? (string) Str::uuid(),
        ], $accessToken, consumerName: $consumerName);
    }

    /**
     * Create an invitation from a background job / M2M service without a human user session
     * (`POST /api/consumer/v1/service/invitations/create`).
     *
     * @param  string  $service  Configured target key in `config('identity.services')`
     * @param  array<string, mixed>  $input  `{ email, roles?, roleKeys?, metadata?, expiresInHours?, idempotencyKey? }`
     * @param  list<string>  $scopes  Optional override scopes
     * @return array<string, mixed>
     */
    public function createServiceInvitation(string $service, array $input, array $scopes = []): array
    {
        $token = app(IdentityServiceAuth::class)->token($service, $scopes);

        /** @var array<string, mixed> $data */
        $data = $this->http()
            ->withToken($token)
            ->post('/api/consumer/v1/service/invitations/create', [
                'input' => $this->withIdempotencyKey($input),
            ])
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Read an invitation from a background job / M2M service (`POST /api/consumer/v1/service/invitations/read`).
     *
     * @param  list<string>  $scopes
     * @return array<string, mixed>
     */
    public function readServiceInvitation(string $service, string $invitationId, array $scopes = []): array
    {
        $token = app(IdentityServiceAuth::class)->token($service, $scopes);

        /** @var array<string, mixed> $data */
        $data = $this->http()
            ->withToken($token)
            ->post('/api/consumer/v1/service/invitations/read', [
                'input' => ['invitationId' => $invitationId],
            ])
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Lazily iterate through all pages of any cursor-paginated Consumer v1 query endpoint
     * (e.g. `app/users/query`, `app/invitations/query`, `app/roles/options`, `app/permissions/options`).
     *
     * @param  array<string, mixed>  $input
     * @return \Generator<int, array<string, mixed>>
     */
    public function paginateConsumer(string $endpoint, array $input = [], #[SensitiveParameter] ?string $accessToken = null): \Generator
    {
        $cursor = isset($input['cursor']) && is_string($input['cursor']) ? $input['cursor'] : null;

        do {
            $pageInput = $input;
            if ($cursor !== null) {
                $pageInput['cursor'] = $cursor;
            } else {
                unset($pageInput['cursor']);
            }

            $response = $this->consumerApi($endpoint, $pageInput, $accessToken);
            $data = is_array($response['data'] ?? null) ? $response['data'] : $response;
            $items = is_array($data['items'] ?? null)
                ? $data['items']
                : (is_array($data['options'] ?? null) ? $data['options'] : []);

            foreach ($items as $item) {
                if (is_array($item)) {
                    /** @var array<string, mixed> $item */
                    yield $item;
                }
            }

            $cursor = is_string($data['nextCursor'] ?? null) && $data['nextCursor'] !== ''
                ? $data['nextCursor']
                : null;
        } while ($cursor !== null);
    }

    // -- Operations, Step-Up & Delegations (Impersonation) --------------------

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function operationStatus(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('operations/status', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function startStepUp(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('step-up/start', $this->withIdempotencyKey($input), $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function redeemStepUp(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('step-up/redeem', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function delegationOptions(array $input = [], #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('delegations/options', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function startDelegation(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('delegations/start', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function redeemDelegation(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('delegations/redeem', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function checkDelegation(array $input = [], #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('delegations/check', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function stopDelegation(array $input = [], #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('delegations/stop', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function authorizeDelegatedOperation(array $input, #[SensitiveParameter] ?string $accessToken = null): array
    {
        return $this->consumerApi('delegations/authorize-operation', $input, $accessToken);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function completeDelegatedOperation(array $input): array
    {
        return $this->consumerOutcomeApi('delegations/complete-operation', $input);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function delegatedOperationStatus(array $input): array
    {
        return $this->consumerOutcomeApi('delegations/operation-status', $input);
    }

    // -------------------------------------------------------------------------
    // Consumer Sync API (2-Way User Sync & Bulk Import — No User Session Needed)
    // -------------------------------------------------------------------------

    /**
     * Call any Identity Platform Consumer Sync v1 operation directly.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function syncApi(string $operation, array $payload = []): array
    {
        /** @var array<string, mixed> $data */
        $data = $this->clientHttp()
            ->post('/api/consumer-sync/v1/'.ltrim($operation, '/'), $payload)
            ->throw()
            ->json();

        return $data;
    }

    /**
     * Read one or more profiles by Identity Platform subject ID (`consumerSyncReadInputSchema`: `{ subjects: [...] }`).
     *
     * @param  string|list<string>  $subjects
     * @return array<string, mixed>
     */
    public function readSyncProfiles(string|array $subjects): array
    {
        $list = array_values(array_unique(is_array($subjects) ? $subjects : [$subjects]));

        return $this->syncApi('profiles.read', ['subjects' => $list]);
    }

    /** @return array<string, mixed> */
    public function readSyncProfile(string $subject): array
    {
        $response = $this->readSyncProfiles([$subject]);
        if (array_key_exists('profiles', $response)) {
            $profiles = is_array($response['profiles']) ? $response['profiles'] : [];
            if (! is_array($profiles[0] ?? null)) {
                throw new RuntimeException("Identity Platform sync profile not found for subject [{$subject}].");
            }

            /** @var array<string, mixed> $profile */
            $profile = $profiles[0];

            return $profile;
        }

        return $response;
    }

    /** @return array<string, mixed> */
    public function listSyncProfiles(?string $cursor = null, int $limit = 100): array
    {
        return $this->syncApi('profiles.list', array_filter([
            'cursor' => $cursor,
            'limit' => $limit,
        ], static fn (mixed $v): bool => $v !== null));
    }

    /**
     * Bulk-import local users into Identity Platform (`consumerSyncImportInputSchema`: strict `{ users: [...] }`).
     *
     * @param  list<array<string, mixed>>  $users
     * @return array<string, mixed>
     */
    public function importUsers(array $users): array
    {
        return $this->syncApi('profiles.import', ['users' => $users]);
    }

    /**
     * Idempotently upsert code-owned permissions into Identity Platform's per-application catalog
     * (`POST /api/consumer-sync/v1/permissions.sync`).
     *
     * @param  list<array{key: string, description: string, displayName?: ?string, group?: ?string}>  $permissions
     * @return array<string, mixed>
     *
     * @throws RequestException
     */
    public function syncPermissions(
        array $permissions,
        bool $prune = false,
        bool $dryRun = false,
        ?string $consumerName = null,
    ): array {
        $cfg = $consumerName !== null ? $this->consumerByName($consumerName) : $this->consumer();

        /** @var array<string, mixed> $data */
        $data = $this->http()
            ->withBasicAuth($cfg['client_id'], $cfg['client_secret'])
            ->post('/api/consumer-sync/v1/permissions.sync', [
                'permissions' => $permissions,
                'prune' => $prune,
                'dryRun' => $dryRun,
            ])
            ->throw()
            ->json();

        return $data;
    }

    // -------------------------------------------------------------------------
    // Idiomatic Laravel Entrypoint Shortcuts (also accessible via `Identity` Facade)
    // -------------------------------------------------------------------------

    public function access(): IdentityAccess
    {
        return app(IdentityAccess::class);
    }

    public function sync(): IdentityUserSync
    {
        return app(IdentityUserSync::class);
    }

    /**
     * Build a pre-authenticated M2M HTTP client for a sibling service (`mss`, `cp`, `notifications`).
     *
     * @param  list<string>  $scopes
     */
    public function service(string $service, array $scopes = []): PendingRequest
    {
        return app(IdentityServiceAuth::class)->http($service, $scopes);
    }

    // -------------------------------------------------------------------------
    // Internals
    // -------------------------------------------------------------------------

    public function http(): PendingRequest
    {
        $caBundle = config('identity.http.ca_bundle');

        return Http::baseUrl($this->origin())
            ->acceptJson()
            ->connectTimeout($this->asInt(config('identity.http.connect_timeout', 3), 3))
            ->timeout($this->asInt(config('identity.http.timeout', 10), 10))
            ->withOptions([
                'verify' => is_string($caBundle) && $caBundle !== '' ? $caBundle : true,
            ]);
    }

    private function clientHttp(?string $consumerName = null): PendingRequest
    {
        $cfg = $consumerName !== null ? $this->consumerByName($consumerName) : $this->consumer();

        return $this->http()->withBasicAuth(
            $cfg['client_id'],
            $cfg['client_secret'],
        );
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    private function withIdempotencyKey(array $input): array
    {
        if (! isset($input['idempotencyKey']) || ! is_string($input['idempotencyKey']) || $input['idempotencyKey'] === '') {
            $input['idempotencyKey'] = (string) Str::uuid();
        }

        return $input;
    }

    private function resolveAccessToken(#[SensitiveParameter] ?string $accessToken): string
    {
        $token = $accessToken;
        if ($token === null && app()->bound('session.store')) {
            $token = app(IdentityAccess::class)->accessToken();
        }

        if ($token === null || $token === '') {
            throw new RuntimeException('Missing Identity Platform access token.');
        }

        return $token;
    }

    private function sessionString(string $key): ?string
    {
        if (! app()->bound('session.store')) {
            return null;
        }

        $value = session($key);

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * Fetch and cache the provider JWKS, refreshing once on an unknown `kid`.
     *
     * @return array<string, mixed>|null
     */
    private function findJwk(?string $kid): ?array
    {
        $cacheKey = 'identity.jwks.'.md5($this->origin());
        $cooldownKey = $cacheKey.'.refresh_cooldown';

        $lookup = function (bool $forceRefresh) use ($cacheKey, $cooldownKey, $kid): ?array {
            if ($forceRefresh) {
                // Prevent JWKS refresh DDoS from forged/random `kid` headers.
                if (! Cache::add($cooldownKey, 1, now()->addSeconds(15))) {
                    return null;
                }
                Cache::forget($cacheKey);
            }

            /** @var list<array<string, mixed>> $keys */
            $keys = Cache::remember($cacheKey, now()->addMinutes(30), function (): array {
                $response = $this->http()->get('/api/auth/jwks')->throw()->json();

                return is_array($response) && is_array($response['keys'] ?? null) ? $response['keys'] : [];
            });

            foreach ($keys as $key) {
                if ($kid === null || ($key['kid'] ?? null) === $kid) {
                    return $key;
                }
            }

            return null;
        };

        return $lookup(false) ?? $lookup(true);
    }

    private function base64UrlDecode(string $value): string
    {
        $padded = strtr($value, '-_', '+/');
        $remainder = strlen($padded) % 4;
        if ($remainder > 0) {
            $padded .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode($padded, true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url segment.');
        }

        return $decoded;
    }

    private function asString(mixed $value, string $default = ''): string
    {
        return is_string($value) ? $value : $default;
    }

    private function asInt(mixed $value, int $default = 0): int
    {
        return is_numeric($value) ? (int) $value : $default;
    }
}
