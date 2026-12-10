<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Identity Platform authorization state for the current session and user.
 *
 * Roles and permissions come exclusively from Identity Platform — cached in
 * Laravel's server-side session (`identity.authz`) for fast reads, refreshed
 * live on expiry or sensitive writes, and mirrored to JSON columns on `users`
 * (`identity_roles`, `identity_permissions`, `identity_organization_id`,
 * `identity_synced_at`). Zero Spatie dependency, zero extra database tables.
 *
 * @api
 */
final class IdentityAccess
{
    private const string REQUEST_SNAPSHOT_ATTR = 'identity.authz.request_snapshot';

    public function __construct(
        private readonly IdentityClient $client,
    ) {}

    /**
     * Determine whether authorization middleware should force a live snapshot check
     * for the given HTTP request (defaults to live verification on non-GET/HEAD writes).
     */
    public function shouldRefreshForRequest(Request $request): bool
    {
        return ! $request->isMethodSafe()
            && (bool) config('identity.authz_fresh_on_write', true);
    }

    /**
     * Invalidate cached authorization snapshots for an Identity Platform subject across
     * all workers and session drivers (called automatically by webhook sync listeners).
     */
    public function invalidateSubject(string $subject): void
    {
        if ($subject === '') {
            return;
        }

        Cache::put($this->invalidationCacheKey($subject), microtime(true), now()->addHours(24));
        $this->forgetRequestSnapshot();
    }

    /**
     * Clear any per-request memoized authorization snapshot on the current HTTP request.
     */
    public function forgetRequestSnapshot(): void
    {
        if (app()->bound('request')) {
            request()->attributes->remove(self::REQUEST_SNAPSHOT_ATTR);
        }
    }

    /**
     * Normalize and store an Identity Platform authorization snapshot in session
     * and persist its role/permission JSON columns onto the local User model.
     *
     * @param  array<string, mixed>  $snapshot
     * @param  array{organizationId?: string, roleId?: string}  $selection
     * @return array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int,
     *     fetched_at: float
     * }
     */
    public function storeSnapshot(array $snapshot, array $selection = [], ?Authenticatable $user = null): array
    {
        $normalized = $this->normalizeSnapshot($snapshot, $selection);

        if ($this->hasSession()) {
            session()->put('identity.authz', $normalized);
            session()->forget('identity.session_expired');
        }

        $this->rememberRequestSnapshot($normalized, fresh: true);

        $targetUser = $user ?? $this->authenticatedUser();
        if ($targetUser !== null) {
            $this->syncUserColumns($targetUser, $normalized);
        }

        return $normalized;
    }

    /**
     * Switch the active organization/role context for the current session and
     * refresh the authorization snapshot from Identity Platform.
     *
     * @param  array{organizationId?: string, roleId?: string}  $selection
     * @return array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int,
     *     fetched_at: float
     * }
     */
    public function switchContext(array $selection): array
    {
        $this->forgetRequestSnapshot();

        $token = $this->accessToken();
        if ($token === null) {
            throw new \RuntimeException('No active Identity Platform session to switch context.');
        }

        $snapshot = $this->client->snapshot($token, $selection);

        return $this->storeSnapshot($snapshot, $selection);
    }

    /**
     * Return the active session's authorization snapshot, refreshing live from
     * Identity Platform when expired, invalidated via webhook, or when `$fresh` is true.
     *
     * Deduplicates repeated checks (including stacked `identity.*` middleware on writes)
     * within the same HTTP request via per-request memoization on `$request->attributes`.
     * Returns `null` when no live Identity OIDC session exists (e.g. CLI/jobs).
     *
     * @return array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int,
     *     fetched_at: float
     * }|null
     */
    public function snapshot(bool $fresh = false): ?array
    {
        if (! $this->hasSession()) {
            return null;
        }

        $memoized = $this->getRequestSnapshot();
        if ($memoized !== null && (! $fresh || $memoized['fresh'])) {
            return $memoized['snapshot'];
        }

        /** @var array{roles?: list<string>, permissions?: list<string>, organization_id?: ?string, role_id?: ?string, selection?: array<string, string>, expires_at?: int, fetched_at?: float|int}|null $cached */
        $cached = session('identity.authz');
        $hasOidcSession = is_array(session('identity.session')) && is_string(session('identity.session.access_token'));
        $invalidated = is_array($cached) && $this->isSubjectInvalidated($cached);

        $cachedUnexpired = is_array($cached)
            && ! $invalidated
            && isset($cached['expires_at'])
            && (int) $cached['expires_at'] > time();

        if ($cachedUnexpired) {
            $fetchedAt = is_numeric($cached['fetched_at'] ?? null) ? (float) $cached['fetched_at'] : 0.0;
            $freshWindowRaw = config('identity.authz_fresh_window_seconds', 0);
            $freshWindow = max(0, is_numeric($freshWindowRaw) ? (int) $freshWindowRaw : 0);
            $withinFreshWindow = $fresh && $freshWindow > 0 && $fetchedAt > 0.0 && (microtime(true) - $fetchedAt) < $freshWindow;

            if (! $fresh || $withinFreshWindow) {
                $hydrated = [
                    'roles' => $this->stringList($cached['roles'] ?? []),
                    'permissions' => $this->stringList($cached['permissions'] ?? []),
                    'organization_id' => is_string($cached['organization_id'] ?? null) ? $cached['organization_id'] : null,
                    'role_id' => is_string($cached['role_id'] ?? null) ? $cached['role_id'] : null,
                    'selection' => is_array($cached['selection'] ?? null) ? $cached['selection'] : [],
                    'expires_at' => (int) $cached['expires_at'],
                    'fetched_at' => $fetchedAt,
                ];

                $this->rememberRequestSnapshot($hydrated, fresh: $withinFreshWindow);

                return $hydrated;
            }
        }

        if (! $hasOidcSession) {
            return null;
        }

        $token = $this->accessToken();
        if ($token === null) {
            session()->forget('identity.authz');
            session()->put('identity.session_expired', true);

            $empty = $this->emptySnapshot([]);
            $this->rememberRequestSnapshot($empty, fresh: true);

            return $empty;
        }

        /** @var array{organizationId?: string, roleId?: string} $selection */
        $selection = is_array($cached['selection'] ?? null) ? $cached['selection'] : [];

        try {
            $remote = $this->fetchSnapshotWithRetryOn401($token, $selection);

            return $this->storeSnapshot($remote, $selection);
        } catch (Throwable $e) {
            // Fail closed on a live OIDC session if Identity Platform rejects the token/grant.
            Log::warning('identity.authz_snapshot_refresh_failed', ['message' => $e->getMessage()]);
            session()->forget('identity.authz');
            if ($e instanceof RequestException && $e->response->status() === 401) {
                session()->put('identity.session_expired', true);
            }

            $empty = $this->emptySnapshot($selection);
            $this->rememberRequestSnapshot($empty, fresh: true);

            return $empty;
        }
    }

    /**
     * Whether the active OIDC session's access token expired or was rejected (401) by Identity Platform.
     */
    public function isSessionExpired(): bool
    {
        return $this->hasSession() && session('identity.session_expired') === true;
    }

    /**
     * Recover cleanly from an expired OIDC session instead of stranding the user on a 403 page:
     * JSON/API callers receive 401; browser requests clear the stale local session and bounce
     * through the active consumer's OIDC login route with the intended URL preserved.
     */
    public function expiredSessionResponse(Request $request): ?Response
    {
        if (! $this->isSessionExpired()) {
            return null;
        }

        if ($request->expectsJson()) {
            return response()->json(['message' => 'Identity Platform session expired.'], 401);
        }

        $intended = $request->isMethod('GET') && ! $request->isXmlHttpRequest()
            ? $request->fullUrl()
            : null;

        Auth::guard($this->configString('identity.guard', 'web'))->logout();

        if ($request->hasSession()) {
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            if ($intended !== null) {
                $request->session()->put('url.intended', $intended);
            }
        }

        $consumer = $this->client->consumer($request);

        return redirect()->route($consumer['login_route']);
    }

    /**
     * Return a valid access token for the current OIDC session, automatically
     * refreshing via `refresh_token` when expired, near expiry, or when `$forceRefresh` is true.
     *
     * Coordinates concurrent token rotations across parallel requests using a short-lived
     * `Cache::lock` and 15-second rotation handoff to prevent false logouts.
     */
    public function accessToken(bool $forceRefresh = false): ?string
    {
        if (! $this->hasSession()) {
            return null;
        }

        /** @var array{access_token?: string, refresh_token?: ?string, id_token?: ?string, sid?: ?string, expires_at?: int}|null $oidc */
        $oidc = session('identity.session');
        if (! is_array($oidc) || ! is_string($oidc['access_token'] ?? null) || $oidc['access_token'] === '') {
            return null;
        }

        $expiresAt = (int) ($oidc['expires_at'] ?? 0);
        if (! $forceRefresh && ($expiresAt === 0 || $expiresAt > time() + 15)) {
            return $oidc['access_token'];
        }

        $refreshToken = is_string($oidc['refresh_token'] ?? null) && $oidc['refresh_token'] !== ''
            ? $oidc['refresh_token']
            : null;

        if ($refreshToken === null) {
            return ! $forceRefresh && $expiresAt > time() ? $oidc['access_token'] : null;
        }

        return $this->rotateRefreshTokenSafely($refreshToken, $oidc);
    }

    /** @return list<string> */
    public function roles(bool $fresh = false, Authenticatable|null|false $user = false): array
    {
        if ($user === null) {
            return [];
        }

        if ($user === false || $this->isCurrentUser($user)) {
            $snapshot = $this->snapshot($fresh);
            if ($snapshot !== null) {
                return $snapshot['roles'];
            }
        }

        $target = $user === false ? $this->authenticatedUser() : $user;

        return $target !== null && method_exists($target, 'identityRoles')
            ? $this->stringList($target->identityRoles())
            : [];
    }

    /** @return list<string> */
    public function permissions(bool $fresh = false, Authenticatable|null|false $user = false): array
    {
        if ($user === null) {
            return [];
        }

        if ($user === false || $this->isCurrentUser($user)) {
            $snapshot = $this->snapshot($fresh);
            if ($snapshot !== null) {
                return $snapshot['permissions'];
            }
        }

        $target = $user === false ? $this->authenticatedUser() : $user;

        return $target !== null && method_exists($target, 'identityPermissions')
            ? $this->stringList($target->identityPermissions())
            : [];
    }

    /**
     * @param  string|list<string>  $roles
     */
    public function hasRole(string|array $roles, bool $fresh = false, Authenticatable|null|false $user = false): bool
    {
        if ($user === null) {
            return false;
        }

        $expected = is_array($roles) ? $roles : [$roles];

        return array_intersect($expected, $this->roles($fresh, $user)) !== [];
    }

    /**
     * @param  string|list<string>  $permissions
     */
    public function hasPermission(string|array $permissions, bool $fresh = false, Authenticatable|null|false $user = false): bool
    {
        if ($user === null) {
            return false;
        }

        $expected = is_array($permissions) ? $permissions : [$permissions];

        return array_intersect($expected, $this->permissions($fresh, $user)) !== [];
    }

    /**
     * @param  string|list<string>  $permissions
     *
     * @throws AuthorizationException
     */
    public function authorize(string|array $permissions, Authenticatable|null|false $user = false, bool $fresh = false): void
    {
        if (! $this->hasPermission($permissions, fresh: $fresh, user: $user)) {
            throw new AuthorizationException('This action is unauthorized.');
        }
    }

    /**
     * @throws AuthorizationException
     */
    public function authorizeStaff(Authenticatable|null|false $user = false, bool $fresh = false): void
    {
        $this->authorize($this->configString('identity.permissions.staff_permission', 'staff.access'), $user, $fresh);
    }

    /**
     * @throws AuthorizationException
     */
    public function authorizeAdmin(Authenticatable|null|false $user = false, bool $fresh = false): void
    {
        $this->authorize($this->configString('identity.permissions.admin_permission', 'admin.access'), $user, $fresh);
    }

    public function isStaff(Authenticatable|null|false $user = false, bool $fresh = false): bool
    {
        return $this->hasPermission($this->configString('identity.permissions.staff_permission', 'staff.access'), fresh: $fresh, user: $user);
    }

    public function isAdmin(Authenticatable|null|false $user = false, bool $fresh = false): bool
    {
        return $this->hasPermission($this->configString('identity.permissions.admin_permission', 'admin.access'), fresh: $fresh, user: $user);
    }

    public function organizationId(Authenticatable|null|false $user = false): ?string
    {
        if ($user === null) {
            return null;
        }

        if ($user === false || $this->isCurrentUser($user)) {
            $snapshot = $this->snapshot(false);
            if ($snapshot !== null) {
                return $snapshot['organization_id'];
            }
        }

        $target = $user === false ? $this->authenticatedUser() : $user;
        if ($target instanceof Model) {
            $orgId = $target->getAttribute('identity_organization_id');

            return is_string($orgId) && $orgId !== '' ? $orgId : null;
        }

        return null;
    }

    public function selectedRoleId(): ?string
    {
        return $this->snapshot(false)['role_id'] ?? null;
    }

    /**
     * Persist Identity Platform role/permission columns directly onto the User model.
     *
     * @param  array{roles: list<string>, permissions: list<string>, organization_id: ?string}  $normalized
     */
    public function syncUserColumns(Authenticatable $user, array $normalized): void
    {
        if (! $user instanceof Model) {
            return;
        }

        $dirty = $user->getAttribute('identity_roles') !== $normalized['roles']
            || $user->getAttribute('identity_permissions') !== $normalized['permissions']
            || $user->getAttribute('identity_organization_id') !== $normalized['organization_id']
            || $user->getAttribute('identity_synced_at') === null;

        if (! $dirty) {
            return;
        }

        $user->forceFill([
            'identity_roles' => $normalized['roles'],
            'identity_permissions' => $normalized['permissions'],
            'identity_organization_id' => $normalized['organization_id'],
            'identity_synced_at' => now(),
        ])->saveQuietly();
    }

    /**
     * @param  array<string, mixed>  $snapshot
     * @param  array{organizationId?: string, roleId?: string}  $selection
     * @return array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int,
     *     fetched_at: float
     * }
     */
    private function normalizeSnapshot(array $snapshot, array $selection): array
    {
        $configuredTtl = config('identity.authz_cache_seconds', 60);
        $ttl = max(5, is_numeric($configuredTtl) ? (int) $configuredTtl : 60);
        $expiresAt = time() + $ttl;

        if (is_string($snapshot['expires_at'] ?? null) && $snapshot['expires_at'] !== '') {
            try {
                $remoteExpiresAt = Carbon::parse($snapshot['expires_at'])->getTimestamp();
                $expiresAt = min($expiresAt, $remoteExpiresAt);
            } catch (Throwable) {
                // Keep local TTL if timestamp format is unexpected.
            }
        }

        $orgId = is_string($snapshot['organization_id'] ?? null) && $snapshot['organization_id'] !== ''
            ? $snapshot['organization_id']
            : ($selection['organizationId'] ?? null);

        $roleId = is_string($snapshot['selected_role_id'] ?? null) && $snapshot['selected_role_id'] !== ''
            ? $snapshot['selected_role_id']
            : ($selection['roleId'] ?? null);

        return [
            'roles' => $this->stringList($snapshot['roles'] ?? []),
            'permissions' => $this->stringList($snapshot['permissions'] ?? []),
            'organization_id' => is_string($orgId) && $orgId !== '' ? $orgId : null,
            'role_id' => is_string($roleId) && $roleId !== '' ? $roleId : null,
            'selection' => array_filter([
                'organizationId' => is_string($orgId) ? $orgId : null,
                'roleId' => is_string($roleId) ? $roleId : null,
            ], static fn (?string $v): bool => $v !== null && $v !== ''),
            'expires_at' => $expiresAt,
            'fetched_at' => microtime(true),
        ];
    }

    /**
     * @param  array{organizationId?: string, roleId?: string}  $selection
     * @return array<string, mixed>
     */
    private function fetchSnapshotWithRetryOn401(string $token, array $selection): array
    {
        try {
            return $this->client->snapshot($token, $selection);
        } catch (RequestException $e) {
            if ($e->response->status() !== 401 || ! $this->hasRefreshToken()) {
                throw $e;
            }

            $refreshedToken = $this->accessToken(forceRefresh: true);
            if ($refreshedToken === null || $refreshedToken === $token) {
                throw $e;
            }

            return $this->client->snapshot($refreshedToken, $selection);
        }
    }

    private function hasRefreshToken(): bool
    {
        $refresh = session('identity.session.refresh_token');

        return is_string($refresh) && $refresh !== '';
    }

    /**
     * @param  array{access_token?: string, refresh_token?: ?string, id_token?: ?string, sid?: ?string, expires_at?: int}  $oidc
     */
    private function rotateRefreshTokenSafely(string $refreshToken, array $oidc): ?string
    {
        $hash = hash('sha256', $refreshToken);
        $handoffKey = 'identity.refresh.handoff.'.$hash;
        $lockKey = 'identity.refresh.lock.'.$hash;

        $adoptHandoff = static function (string $key): ?string {
            $cached = Cache::get($key);
            if (! is_array($cached) || ! is_string($cached['access_token'] ?? null) || $cached['access_token'] === '') {
                return null;
            }

            session()->put('identity.session', $cached);

            return $cached['access_token'];
        };

        if (($adopted = $adoptHandoff($handoffKey)) !== null) {
            return $adopted;
        }

        $performRefresh = function () use ($refreshToken, $oidc, $handoffKey, $adoptHandoff): ?string {
            if (($adopted = $adoptHandoff($handoffKey)) !== null) {
                return $adopted;
            }

            try {
                $refreshed = $this->client->refreshToken($refreshToken);
                $updated = [
                    'access_token' => $refreshed['access_token'],
                    'refresh_token' => $refreshed['refresh_token'] ?? $refreshToken,
                    'id_token' => $refreshed['id_token'] ?? ($oidc['id_token'] ?? null),
                    'sid' => $oidc['sid'] ?? null,
                    'expires_at' => time() + (int) ($refreshed['expires_in'] ?? 300),
                ];

                session()->put('identity.session', $updated);
                Cache::put($handoffKey, $updated, now()->addSeconds(15));

                return $updated['access_token'];
            } catch (Throwable $e) {
                Log::warning('identity.access_token_refresh_failed', ['message' => $e->getMessage()]);

                return null;
            }
        };

        $store = Cache::getStore();
        if ($store instanceof LockProvider) {
            try {
                /** @var string|null $result */
                $result = $store->lock($lockKey, 10)->block(5, $performRefresh);

                return $result;
            } catch (Throwable) {
                // Fall back to handoff check or direct refresh if lock times out or backend errors.
                return $adoptHandoff($handoffKey) ?? $performRefresh();
            }
        }

        return $performRefresh();
    }

    /**
     * @param  array{roles?: list<string>, permissions?: list<string>, organization_id?: ?string, role_id?: ?string, selection?: array<string, string>, expires_at?: int, fetched_at?: float|int}  $cached
     */
    private function isSubjectInvalidated(array $cached): bool
    {
        $user = $this->authenticatedUser();
        if (! $user instanceof Model) {
            return false;
        }

        $subject = $user->getAttribute('identity_subject');
        if (! is_string($subject) || $subject === '') {
            return false;
        }

        $invalidatedAt = Cache::get($this->invalidationCacheKey($subject));
        if (! is_numeric($invalidatedAt)) {
            return false;
        }

        $fetchedAt = is_numeric($cached['fetched_at'] ?? null) ? (float) $cached['fetched_at'] : 0.0;

        return (float) $invalidatedAt > $fetchedAt;
    }

    private function invalidationCacheKey(string $subject): string
    {
        return 'identity.authz.invalidated_at.'.hash('sha256', $subject);
    }

    /**
     * @param  array{organizationId?: string, roleId?: string}  $selection
     * @return array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int,
     *     fetched_at: float
     * }
     */
    private function emptySnapshot(array $selection): array
    {
        return [
            'roles' => [],
            'permissions' => [],
            'organization_id' => null,
            'role_id' => null,
            'selection' => $selection,
            'expires_at' => 0,
            'fetched_at' => 0.0,
        ];
    }

    /**
     * @param  array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int,
     *     fetched_at: float
     * }  $snapshot
     */
    private function rememberRequestSnapshot(array $snapshot, bool $fresh): void
    {
        if (! app()->bound('request')) {
            return;
        }

        request()->attributes->set(self::REQUEST_SNAPSHOT_ATTR, [
            'snapshot' => $snapshot,
            'fresh' => $fresh,
        ]);
    }

    /**
     * @return array{
     *     snapshot: array{
     *         roles: list<string>,
     *         permissions: list<string>,
     *         organization_id: ?string,
     *         role_id: ?string,
     *         selection: array<string, string>,
     *         expires_at: int,
     *         fetched_at: float
     *     },
     *     fresh: bool
     * }|null
     */
    private function getRequestSnapshot(): ?array
    {
        if (! app()->bound('request')) {
            return null;
        }

        $value = request()->attributes->get(self::REQUEST_SNAPSHOT_ATTR);
        if (! is_array($value) || ! is_array($value['snapshot'] ?? null) || ! is_bool($value['fresh'] ?? null)) {
            return null;
        }

        /** @var array{
         *     snapshot: array{
         *         roles: list<string>,
         *         permissions: list<string>,
         *         organization_id: ?string,
         *         role_id: ?string,
         *         selection: array<string, string>,
         *         expires_at: int,
         *         fetched_at: float
         *     },
         *     fresh: bool
         * } $value
         */
        return $value;
    }

    /** @return list<string> */
    private function stringList(mixed $values): array
    {
        if (! is_array($values)) {
            return [];
        }

        return array_values(array_unique(array_filter($values, static fn (mixed $v): bool => is_string($v) && $v !== '')));
    }

    private function hasSession(): bool
    {
        return app()->bound('session.store');
    }

    private function authenticatedUser(): ?Authenticatable
    {
        $active = Auth::user();
        if ($active instanceof Authenticatable) {
            return $active;
        }

        return Auth::guard($this->configString('identity.guard', 'web'))->user();
    }

    private function isCurrentUser(Authenticatable $user): bool
    {
        $current = $this->authenticatedUser();
        if ($current === null) {
            return false;
        }

        $currentId = $current->getAuthIdentifier();
        $targetId = $user->getAuthIdentifier();

        return (is_int($currentId) || is_string($currentId))
            && (is_int($targetId) || is_string($targetId))
            && (string) $currentId === (string) $targetId;
    }

    private function configString(string $key, string $default): string
    {
        $value = config($key, $default);

        return is_string($value) && $value !== '' ? $value : $default;
    }
}
