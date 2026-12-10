# Authentication, Multi-Host Scoping & Authorization

## 1. Interactive OIDC Login & Logout (Zero Extra Tables)

### Architecture

Instead of storing PKCE challenges, login intents, or session ledgers in custom database tables, `IdentityAuthController` stores `{ state, nonce, verifier, return_to }` in Laravel's encrypted server-side `session('identity.oidc')` and establishes a standard Laravel session via `Auth::guard(...)->login($user)`.

### Security Checks Enforced on `/auth/callback`

1. **Constant-time state verification** (`hash_equals`) + one-time `session()->pull('identity.oidc')`.
2. **RFC 9207 issuer verification**: if `?iss=` is present, it must equal `$client->issuer()`.
3. **PKCE S256** code exchange with confidential HTTP Basic client authentication.
4. **Native Ed25519 (`EdDSA`) JWKS verification** using PHP 8.4 `sodium_crypto_sign_verify_detached`:
   - Validates `iss`, `aud`, `exp`/`nbf` (with `clock_skew_seconds`), `nonce`, and `urn:identity-platform:application`.
   - JWKS is cached in Laravel `Cache` for 30 minutes, with a 15-second cooldown on unknown `kid` refreshes to prevent JWKS DDoS.
5. **Subject-bound userinfo**: `userinfo['sub']` must match `id_token['sub']`.
6. **Session regeneration** (`$request->session()->regenerate()`) to prevent session fixation.

### Clean Entry, Error Handling, Instant Logout & Local Logout Overrides

- **Direct OIDC redirect**: Mount `IdentityRoutes::session()` and `IdentityRoutes::oidc()`. Clicking your app's sign-in link sends a full browser navigation to `/auth/redirect` → Identity Platform `/api/auth/oauth2/authorize`.
- **No SSO error loops**: If Identity Platform returns `?error=...` on `/auth/callback`, the controller redirects to `/?type=error` with a validation error instead of bouncing back into `/auth/redirect`.
- **Instant Logout (no confirmation screen)**: `IdentityAuthController::logout()` invalidates the local Laravel session and redirects to `/api/auth/oauth2/end-session` **only when** a signed `id_token_hint` is stored in session (omitting `state`, so Identity Platform terminates the central session immediately). `/signed-out` strips protocol parameters and redirects cleanly to `/?type=logout` (or `config('identity.post_logout_redirect_route')`). If no `id_token_hint` exists, logout redirects directly to `/?type=logout`.
- **Inertia-aware external redirects**: When an Inertia XHR request (`X-Inertia: true`) hits `/auth/redirect`, `/logout`, or `/auth/security`, the controller responds with raw HTTP `409` and `X-Inertia-Location` (no hard `inertiajs/inertia-laravel` dependency required).
- **Config-driven local-only logout (`local_logout_overrides`)**: Configure `config('identity.local_logout_overrides')` as `[sessionKey => redirectUrl]` when an isolated host session (such as staff impersonation on a secondary portal subdomain) should terminate locally and return to a target URL without signing the user out of Identity Platform centrally:

```php
// config/identity.php
'local_logout_overrides' => [
    'partner_impersonation' => 'https://admin.example.com/partners',
],
```

---

## 2. Multi-Host Scoping (Multiple Subdomains in One Laravel App)

Each host in `config('identity.hosts')` resolves its own OIDC client coordinates via `IdentityClient::consumer($request)`:

- Default host uses top-level `IDENTITY_*` environment variables (`post_login_route`, `login_route`).
- Additional hosts use `config('identity.consumers.<host>')` with an explicit `'name'` key (e.g. `'partner'`), independent `application_id`, `client_id`, `client_secret`, `redirect_uri`, `logout_redirect_uri`, `post_login_route`, and `login_route`.
- Keep host-isolated session cookies (`SESSION_DOMAIN` unset) so subdomains never collide; Identity Platform provides silent SSO between them.

---

## 3. Roles & Permissions (Identity Platform Only — Zero Spatie)

Authorization flows through four synchronized layers designed for low latency and instant revocation:

1. **Per-request memoization (`$request->attributes`)**: deduplicates stacked `identity.*` middleware (e.g. `identity.staff` + `identity.admin` + `identity.permission:...`) and repeated `Identity::access()` calls within the same HTTP request into **at most one** Identity Platform round-trip (Octane/Swoole safe).
2. **Session cache (`session('identity.authz')`) + instant webhook invalidation**: stores `{ roles, permissions, organization_id, role_id, selection, expires_at, fetched_at }` (capped at `min(authz_cache_seconds, remote expires_at)`, default 60s). Calling `IdentityAccess::invalidateSubject($subject)` (triggered automatically by `HandleIdentityWebhookSync` on `grant.revoked`, `client.grants_revoked`, `grant.created`, `grant.updated`, `role.updated`, and `profile.invalidated`) marks a shared `Cache` epoch so unexpired session caches across **every session driver and PHP-FPM worker** refetch live on the very next request.
3. **Live write verification, refresh-token rotation coordination & graceful expired-session recovery**:
   - State-changing writes (`POST`/`PUT`/`PATCH`/`DELETE`) verify live once per request when `identity.authz_fresh_on_write` is `true` (default). Optional `identity.authz_fresh_window_seconds` (default `0`; e.g. `5`–`15` when webhooks are active) avoids external RTTs across rapid write bursts while still honoring instant webhook invalidation.
   - If `/api/authorization/snapshot` returns `401` while a `refresh_token` is available, `IdentityAccess` rotates the token once (coordinated via `Cache::lock` + a 15-second handoff cache so parallel requests never race and falsely log users out) and retries the snapshot before failing closed.
   - Authorization HTTP calls use tighter timeouts (`identity.http.connect_timeout: 3`, `identity.http.authz_timeout: 5`) to prevent PHP-FPM worker starvation during upstream latency spikes.
   - If the OIDC access token is expired and cannot be refreshed — or Identity Platform still returns `401` — `IdentityAccess` fails closed (`[]`) and flags `session('identity.session_expired', true)`. All `identity.*` middleware call `IdentityAccess::expiredSessionResponse($request)`, returning `401` for JSON/API callers or logging out the stale local session and redirecting browsers to the active consumer's `login_route` (preserving `url.intended`).
4. **Persisted JSON mirror on `users`**: `identity_roles` (`jsonb` on PostgreSQL / `json` on SQLite & MySQL), `identity_permissions`, `identity_organization_id`, and `identity_synced_at` — used by CLI commands, queued jobs, and Eloquent queries when no interactive web session exists.

### Explicit Route Middleware

Because authorization is owned externally by Identity Platform, routes use explicit `identity.*` middleware so developers and agents immediately know the source of truth (Laravel `can:<ability>,<model>` remains strictly for record-level Model Policies):

```php
// Staff / Admin boundary guards (configurable via identity.permissions.*)
Route::middleware(['auth', 'verified', 'identity.staff'])->group(function () {
    Route::get('/orders', ...);
});

Route::middleware(['auth', 'verified', 'identity.admin'])->group(function () {
    Route::get('/settings/system', ...);
});

// Role guard (OR semantics across comma or pipe separated roles)
Route::middleware(['auth', 'identity.role:admin,ops'])->group(function () {
    Route::get('/admin/orders', ...);
});

// Permission guard (OR semantics across comma or pipe separated permissions)
Route::post('/admin/orders/{order}/refund', ...)
    ->middleware(['auth', 'identity.permission:orders.refund']);
```

### Explicit Programmatic Access & Model Helpers

`AuthIdentityBridgeServiceProvider` intentionally does **not** install a global `Gate::before()` hook. Local Model Policies stay explicit, while Identity Platform checks call `Identity::access()` directly:

```php
use IdentityPlatform\Laravel\Facades\Identity;

// Live session + persisted User fallback checks
Identity::access()->isStaff();                           // checks staff_permission
Identity::access()->isAdmin();                           // checks admin_permission
Identity::access()->authorizeStaff();                    // throws AuthorizationException
Identity::access()->authorizeAdmin();                    // throws AuthorizationException
Identity::access()->authorize('orders.refund');          // throws AuthorizationException
Identity::access()->hasRole(['admin', 'ops']);
Identity::access()->hasPermission('orders.refund');
Identity::access()->permissions(fresh: true);            // live snapshot refetch
Identity::access()->organizationId();
Identity::access()->switchContext(['organizationId' => $orgId, 'roleId' => $roleId]);

// Persisted User model trait (`HasIdentity`) & Eloquent queries
$user->identityRoles();
$user->identityPermissions();
$user->isIdentityStaff();
$user->isIdentityAdmin();
$user->hasIdentityRole('admin');
$user->hasIdentityPermission('orders.refund');
User::whereJsonContains('identity_roles', 'admin')->get();
```

### Permission Catalog Sync (JSON + PHP Manifests → Identity Platform)

Declare permissions in code-owned JSON or PHP manifests under `config('identity.permissions.sources')` (for the default consumer) and `config('identity.permissions.consumer_sources.<name>')` (for secondary host consumers). Sync them idempotently into Identity Platform's per-application catalog via `POST /api/consumer-sync/v1/permissions.sync`:

```bash
php artisan identity:sync-permissions --dry-run
php artisan identity:sync-permissions
php artisan identity:sync-permissions --consumer=partner
php artisan identity:sync-permissions --prune   # skips permissions currently assigned to roles
```

---

## 4. Scoped Support Delegations (User-to-User Impersonation)

Mounted via `IdentityRoutes::delegation()`:

- `POST /identity/delegation/start` (`{ subjectId, reason, returnUrl?, durationMinutes? }`) — starts a scoped delegation in Identity Platform and redirects to `approvalUrl` if approval/step-up is required.
- `GET /identity/delegation/redeem?token=...` — redeems the delegation token and stores `{ id, status, expiresAt, actorName, subjectName, stopRoute }` in `session('identity.delegation')`.
- `POST /identity/delegation/stop` — stops the delegation in Identity Platform and clears `session('identity.delegation')`.
