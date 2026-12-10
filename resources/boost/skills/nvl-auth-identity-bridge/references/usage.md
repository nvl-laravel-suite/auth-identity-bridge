# Usage & Integration Rules: `nvl/auth-identity-bridge`

Read [installation](installation.md) for publish tags and commands, and [API](api.md) for exact method signatures.

## 1. Zero-Table Schema & User Model

- Publish or vendor-load the single migration (`2026_12_09_000001_nvl_auth_identity_bridge_user_columns.php`), which adds 5 nullable columns onto `config('identity.users_table', 'users')`: `identity_subject` (unique), `identity_roles` (`jsonb` on PostgreSQL, `json` elsewhere), `identity_permissions`, `identity_organization_id` (indexed), and `identity_synced_at`.
- Set `identity.migrations.enabled` to `false` if you publish and manage the migration in your host application.
- Leave `identity.user_model` as `null` to inherit `auth.providers.users.model`, or set an explicit Eloquent `Authenticatable` model class. Add `HasIdentity` and cast `identity_roles` / `identity_permissions` to `array` and `identity_synced_at` to `datetime`.

## 2. OIDC Login, Logout & Multi-Host Consumers

- Mount routes via `IdentityRoutes::session()`, `IdentityRoutes::oidc()`, `IdentityRoutes::webhooks()`, and `IdentityRoutes::delegation()`.
- Exempt `auth/backchannel-logout` and `identity/events` from CSRF verification in `bootstrap/app.php`.
- Configure secondary hosts under `config('identity.consumers.<host>')` with independent `name`, `application_id`, `client_id`, `client_secret`, `redirect_uri`, `logout_redirect_uri`, `post_login_route`, and `login_route`. Keep `SESSION_DOMAIN` unset so subdomains keep isolated cookies while Identity Platform handles SSO.
- Use `config('identity.local_logout_overrides')` (`[sessionKey => redirectUrl]`) when an isolated impersonation session on a secondary host must end locally without triggering central Identity Platform end-session.

## 3. Authorization & Expired-Session Recovery

- Guard routes explicitly with `identity.staff`, `identity.admin`, `identity.role:...`, and `identity.permission:...`.
- `AuthIdentityBridgeServiceProvider` does not register a global `Gate::before()` hook; use `Identity::access()` for programmatic checks and keep Laravel `can:<ability>,<model>` strictly for record-level Model Policies.
- Safe requests (`GET`/`HEAD`) read the short-lived session snapshot (`identity.authz_cache_seconds`, default 60s). State-changing requests (`POST`/`PUT`/`PATCH`/`DELETE`) verify live once per request when `identity.authz_fresh_on_write` is `true` (deduplicated across stacked `identity.*` middleware via `$request->attributes`, with optional `identity.authz_fresh_window_seconds` grace window for rapid write bursts when webhooks are active).
- `HandleIdentityWebhookSync` automatically calls `IdentityAccess::invalidateSubject($subject)` on `grant.revoked`, `client.grants_revoked`, `grant.created`, `grant.updated`, `role.updated`, and `profile.invalidated`, invalidating unexpired session snapshots across all session drivers and workers immediately.
- When `/api/authorization/snapshot` returns `401` while a `refresh_token` exists, `IdentityAccess` rotates the token once (coordinated via `Cache::lock` + 15s handoff cache) and retries before failing closed and invoking `IdentityAccess::expiredSessionResponse($request)` (`401` for JSON; local logout + login redirect preserving `url.intended` for browsers).

## 4. Consumer v1 APIs, Account Lifecycle & Multi-Host Targeting

- Every `IdentityClient` Consumer v1 helper sends the strict `{ token, organizationId?, roleId?, input }` envelope, serializes empty inputs as `{}`, auto-refreshes near-expiry session tokens, and injects UUID `idempotencyKey` values on mutations when omitted.
- Pass `consumerName: '<name>'` (e.g. `'partner'`) when administering roles, access grants, invitations, or account recovery for a sibling consumer application.
- Delegate password reset, email verification resend, and verified email changes to Identity Platform via `Identity::sendUserRecovery()`, `Identity::sendUserVerification()`, and `Identity::requestUserEmailChange()`.
- Use `Identity::consumerApi()`, `Identity::consumerOutcomeApi()`, and `Identity::syncApi()` as escape hatches for any newly deployed Identity Platform endpoint.

## 5. Permission Manifests, 2-Way Sync, Webhooks & M2M

- Declare code-owned JSON or PHP permission manifests in `config('identity.permissions.sources')` (and `consumer_sources.<name>`) and run `php artisan identity:sync-permissions [--consumer=...] [--dry-run] [--prune]`.
- Reconcile profiles via `php artisan identity:sync` / `php artisan identity:import`, and keep `HandleIdentityWebhookSync` enabled (`identity.webhook_auto_sync = true`) to react to `profile.invalidated`, `invitation.accepted`, `grant.revoked`, and `client.grants_revoked`.
- Call sibling services via `Http::identityService('<service>', ['scope.one'])` or `Identity::service(...)`, and protect inbound M2M or SSR/BFF machine-key routes with `identity.service:<permission>` (accepts `Authorization: Bearer <jwt|idp_mk_...>` or `X-API-Key: idp_mk_...`).
- Verify host readiness with `php artisan nvl:auth-identity-bridge:doctor --strict`.

## 6. Minimal PHP Integration Recipe

```php
<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Facades\Identity;
use IdentityPlatform\Laravel\Routes\IdentityRoutes;

IdentityRoutes::session();
IdentityRoutes::oidc();
IdentityRoutes::webhooks();
IdentityRoutes::delegation();

$roles = Identity::listRoles();
$access = Identity::access()->isStaff();
```
