# NVL Auth Identity Bridge (`nvl/auth-identity-bridge`)

Lean, zero-table Laravel 13 bridge for **Identity Platform** (`IdentityPlatform\Laravel`).

- **Zero extra database tables** — adds only 5 nullable columns onto your existing `users` table (`identity_subject`, `identity_roles`, `identity_permissions`, `identity_organization_id`, `identity_synced_at`).
- **Zero third-party OIDC/JOSE/JWT libraries** — pure PHP 8.4 `ext-sodium` Ed25519 JWKS verification + Laravel's native `Http`, `Session`, `Cache`, and `Auth`.
- **Multi-host OIDC consumers** — run multiple subdomains (e.g. `admin.*` and `portal.*`) from one Laravel app with independent Identity Platform applications/clients and config-driven `local_logout_overrides`.
- **Explicit authorization middleware** — `identity.staff`, `identity.admin`, `identity.role:...`, `identity.permission:...` with live snapshot refresh on state-changing writes and graceful expired-session re-authentication (browser redirect preserving `url.intended`; `401` for JSON).
- **Consumer v1 APIs** — users, profiles, metadata, roles, access grants, invitations, account recovery (`sendUserRecovery`), email verification resend (`sendUserVerification`), verified email changes (`requestUserEmailChange`), step-up, and delegations.
- **Code-owned permission manifests** — gather JSON + PHP manifests and sync per-application catalogs via `php artisan identity:sync-permissions`.
- **2-way user sync & webhooks** — `identity:sync`, `identity:import`, OIDC Back-Channel Logout 1.0, and HMAC-SHA256 signed event webhooks (`HandleIdentityWebhookSync`).
- **M2M service-to-service auth** — outbound `Http::identityService('orders', ['tasks.create'])` and inbound `identity.service:...` supporting OAuth2 JWTs and `idp_mk_` machine keys.

## Installation

```bash
composer require nvl/auth-identity-bridge

php artisan vendor:publish --tag=nvl-auth-identity-bridge-config
php artisan vendor:publish --tag=nvl-auth-identity-bridge-migrations
php artisan migrate
php artisan nvl:auth-identity-bridge:doctor
```

Add the `HasIdentity` trait and casts to your user model:

```php
use IdentityPlatform\Laravel\Concerns\HasIdentity;

final class User extends Authenticatable
{
    use HasIdentity;

    protected function casts(): array
    {
        return [
            'identity_roles' => 'array',
            'identity_permissions' => 'array',
            'identity_synced_at' => 'datetime',
        ];
    }
}
```

Register routes in `routes/web.php` (and exempt `auth/backchannel-logout` and `identity/events` from CSRF verification):

```php
use IdentityPlatform\Laravel\Routes\IdentityRoutes;

IdentityRoutes::session();
IdentityRoutes::oidc();
IdentityRoutes::webhooks();
IdentityRoutes::delegation();
```

## Documentation

- [Auth & Authorization](docs/auth-and-authorization.md)
- [Consumer APIs, Account Lifecycle & Mutations](docs/apis-and-mutations.md)
- [2-Way Sync, CLI & Webhooks](docs/sync-and-webhooks.md)
- [Service-to-Service (M2M) Communication](docs/service-communication.md)
- [Upgrading Guide](UPGRADING.md)

## Verification

```bash
php artisan nvl:auth-identity-bridge:doctor --strict
composer verify
```
