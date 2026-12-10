<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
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
    public function __construct(
        private readonly IdentityClient $client,
    ) {}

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
     *     expires_at: int
     * }
     */
    public function storeSnapshot(array $snapshot, array $selection = [], ?Authenticatable $user = null): array
    {
        $normalized = $this->normalizeSnapshot($snapshot, $selection);

        if ($this->hasSession()) {
            session()->put('identity.authz', $normalized);
            session()->forget('identity.session_expired');
        }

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
     *     expires_at: int
     * }
     */
    public function switchContext(array $selection): array
    {
        $token = $this->accessToken();
        if ($token === null) {
            throw new \RuntimeException('No active Identity Platform session to switch context.');
        }

        $snapshot = $this->client->snapshot($token, $selection);

        return $this->storeSnapshot($snapshot, $selection);
    }

    /**
     * Return the active session's authorization snapshot, refreshing live from
     * Identity Platform when expired or when `$fresh` is true.
     *
     * Returns `null` when no live Identity OIDC session exists (e.g. CLI/jobs).
     *
     * @return array{
     *     roles: list<string>,
     *     permissions: list<string>,
     *     organization_id: ?string,
     *     role_id: ?string,
     *     selection: array<string, string>,
     *     expires_at: int
     * }|null
     */
    public function snapshot(bool $fresh = false): ?array
    {
        if (! $this->hasSession()) {
            return null;
        }

        /** @var array{roles?: list<string>, permissions?: list<string>, organization_id?: ?string, role_id?: ?string, selection?: array<string, string>, expires_at?: int}|null $cached */
        $cached = session('identity.authz');
        $hasOidcSession = is_array(session('identity.session')) && is_string(session('identity.session.access_token'));

        if (
            ! $fresh
            && is_array($cached)
            && isset($cached['expires_at'])
            && (int) $cached['expires_at'] > time()
        ) {
            return [
                'roles' => $this->stringList($cached['roles'] ?? []),
                'permissions' => $this->stringList($cached['permissions'] ?? []),
                'organization_id' => is_string($cached['organization_id'] ?? null) ? $cached['organization_id'] : null,
                'role_id' => is_string($cached['role_id'] ?? null) ? $cached['role_id'] : null,
                'selection' => is_array($cached['selection'] ?? null) ? $cached['selection'] : [],
                'expires_at' => (int) $cached['expires_at'],
            ];
        }

        if (! $hasOidcSession) {
            return null;
        }

        $token = $this->accessToken();
        if ($token === null) {
            session()->forget('identity.authz');
            session()->put('identity.session_expired', true);

            return [
                'roles' => [],
                'permissions' => [],
                'organization_id' => null,
                'role_id' => null,
                'selection' => [],
                'expires_at' => 0,
            ];
        }

        /** @var array{organizationId?: string, roleId?: string} $selection */
        $selection = is_array($cached['selection'] ?? null) ? $cached['selection'] : [];

        try {
            $remote = $this->client->snapshot($token, $selection);

            return $this->storeSnapshot($remote, $selection);
        } catch (Throwable $e) {
            // Fail closed on a live OIDC session if Identity Platform rejects the token/grant.
            Log::warning('identity.authz_snapshot_refresh_failed', ['message' => $e->getMessage()]);
            session()->forget('identity.authz');
            if ($e instanceof RequestException && $e->response->status() === 401) {
                session()->put('identity.session_expired', true);
            }

            return [
                'roles' => [],
                'permissions' => [],
                'organization_id' => null,
                'role_id' => null,
                'selection' => $selection,
                'expires_at' => 0,
            ];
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
     * refreshing via `refresh_token` when expired or near expiry.
     */
    public function accessToken(): ?string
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
        if ($expiresAt === 0 || $expiresAt > time() + 15) {
            return $oidc['access_token'];
        }

        $refreshToken = is_string($oidc['refresh_token'] ?? null) && $oidc['refresh_token'] !== ''
            ? $oidc['refresh_token']
            : null;

        if ($refreshToken === null) {
            return $expiresAt > time() ? $oidc['access_token'] : null;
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

            return $updated['access_token'];
        } catch (Throwable $e) {
            Log::warning('identity.access_token_refresh_failed', ['message' => $e->getMessage()]);

            return null;
        }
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
     *     expires_at: int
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
        ];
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
