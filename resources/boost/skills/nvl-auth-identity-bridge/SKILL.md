---
name: nvl-auth-identity-bridge
description: Integrate or audit a Laravel 13 app using nvl/auth-identity-bridge for Identity Platform OIDC PKCE, explicit identity.* authorization middleware, Consumer v1 APIs, account recovery/verification/email-change, permission catalog sync, 2-way user sync, signed webhooks, and M2M service auth.
---

# NVL Auth Identity Bridge

## Architecture & Boundary First

`nvl/auth-identity-bridge` (`IdentityPlatform\Laravel`) is a **lean, zero-table Identity Platform bridge** for PHP 8.4+ / Laravel 13+. It requires no `nvl/core`, `nvl/auth`, Spatie permission tables, or third-party OIDC/JOSE libraries — it runs directly on PHP `ext-sodium` Ed25519 JWKS verification and Laravel's native `Http`, `Session`, `Cache`, and `Auth`.

Before editing, confirm PHP 8.4+/Laravel 13, check [installation](references/installation.md) for publish tags and config keys, [usage](references/usage.md) for integration rules and failure semantics, and [API](references/api.md) for exact method signatures.

## Core Owners

| Concern | Owner (`IdentityPlatform\Laravel`) |
| --- | --- |
| Auto-discovered provider | `AuthIdentityBridgeServiceProvider` |
| Route registration helpers | `IdentityRoutes` (`::session()`, `::oidc()`, `::webhooks()`, `::delegation()`) |
| OIDC, Consumer v1, Sync v1 & Permissions Sync | `IdentityClient` (Facade: `Identity`) |
| Session authz cache, live refresh & expired-session recovery | `IdentityAccess` |
| Route middleware | `RequireIdentityStaff`, `RequireIdentityAdmin`, `RequireIdentityRole`, `RequireIdentityPermission`, `VerifyIdentityServiceToken` |
| 2-way Eloquent user sync & model trait | `IdentityUserSync`, `HasIdentity` |
| Permission manifests (JSON & PHP) | `IdentityPermissionCatalog` + `SyncIdentityPermissionsCommand` |
| M2M service auth | `IdentityServiceAuth` + `Http::identityService(...)` |
| Webhooks & Back-Channel Logout 1.0 | `IdentityWebhookController`, `IdentityEventReceived`, `HandleIdentityWebhookSync` |
| Readiness check | `DoctorCommand` (`nvl:auth-identity-bridge:doctor`) |

## Select the Workflow

- **Setup, zero-table schema & multi-host OIDC:** Add the 5 nullable `identity_*` columns onto the host `users` table (zero auxiliary tables), add `HasIdentity` + `array`/`datetime` casts to the Eloquent user model, mount `IdentityRoutes`, and configure per-host consumers under `config('identity.consumers.<host>')` plus `config('identity.local_logout_overrides')` for isolated local-only logout.
- **Authorization & expired sessions:** Guard routes explicitly with `identity.staff`, `identity.admin`, `identity.role:...`, and `identity.permission:...` (no implicit global gate hook). Non-GET/HEAD writes automatically refresh snapshots live; expired or `401` OIDC sessions log out the stale local session and redirect browsers to login (or return `401` for JSON) instead of stranding users on `403`.
- **Consumer v1 & account lifecycle:** Call `Identity::sendUserRecovery()`, `Identity::sendUserVerification()`, and `Identity::requestUserEmailChange()` instead of mutating local passwords or sending local verification emails. Pass `$consumerName` when managing roles, invitations, or access grants for a secondary host consumer.
- **Permissions, sync, webhooks & M2M:** Sync code-owned JSON/PHP manifests with `php artisan identity:sync-permissions`, reconcile profiles via `identity:sync` / `identity:import`, exempt `auth/backchannel-logout` and `identity/events` from CSRF, and use `Http::identityService(...)` + `identity.service:...` for M2M JWTs and `idp_mk_*` machine keys.

## Verify the Integration

Run `php artisan nvl:auth-identity-bridge:doctor --strict` and exercise OIDC callback/logout, live write-refresh and expired-session recovery, Consumer v1 payloads, webhook signature/replay rejection, and M2M verification in HTTP-boundary tests. Report live Identity Platform flows separately if not executed end to end.
