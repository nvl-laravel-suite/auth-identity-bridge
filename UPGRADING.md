# Upgrading `nvl/auth-identity-bridge`

## Upgrading from 7.x to 8.x (Lean Zero-Table Architecture)

Version 8.0 replaces the multi-table, third-party OIDC adapter layer with a lean, idiomatic Laravel 13 bridge backed exclusively by PHP 8.4 `ext-sodium` and Laravel's native `Http`, `Session`, `Cache`, and `Auth` primitives.

### Breaking Changes

1. **Zero extra package tables:**
   - All auxiliary bridge tables (`identity_logins`, `identity_sessions`, `identity_webhook_deliveries`, `identity_delegation_audits`, etc.) are removed.
   - Instead, a single additive migration (`2026_12_09_000001_nvl_auth_identity_bridge_user_columns.php`) adds five nullable columns onto your existing `users` table: `identity_subject`, `identity_roles`, `identity_permissions`, `identity_organization_id`, and `identity_synced_at`.
   - Keep your host's historical migrations intact; write a reviewed host migration to drop retired legacy tables only after cutover.

2. **Single configuration file (`config/identity.php`):**
   - The legacy `nvl-auth-identity-bridge` wrapper config file and separate opt-in wrapper provider are removed.
   - `IdentityPlatform\Laravel\Providers\AuthIdentityBridgeServiceProvider` is auto-discovered and controlled directly by `config('identity.enabled', false)`.
   - Re-publish config with `php artisan vendor:publish --tag=nvl-auth-identity-bridge-config` and map your environment variables.

3. **Explicit authorization middleware:**
   - Guard routes with `identity.staff`, `identity.admin`, `identity.role:...`, `identity.permission:...`, and `identity.service:...`.
   - Use `IdentityPlatform\Laravel\Concerns\HasIdentity` on your `User` model alongside `'array'` casts for `identity_roles` and `identity_permissions`.

4. **Direct facade and service APIs:**
   - Replace legacy bridge adapter classes with `IdentityPlatform\Laravel\Facades\Identity` (`IdentityClient`), `IdentityAccess`, `IdentityUserSync`, `IdentityServiceAuth`, `IdentityPermissionCatalog`, and `IdentityRoutes`.
   - Account recovery, verification resend, and verified email changes are now first-class Consumer v1 helpers: `Identity::sendUserRecovery()`, `Identity::sendUserVerification()`, and `Identity::requestUserEmailChange()`.

### Upgrade Verification

Run the built-in doctor command and your application tests after migrating:

```bash
php artisan nvl:auth-identity-bridge:doctor --strict
```
