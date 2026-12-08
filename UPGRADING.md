# Upgrading

The initial suite package uses the 7.x family version. Replace the Composer requirement `identity-platform/laravel` with `nvl/auth-identity-bridge`. PHP imports remain `IdentityPlatform\Laravel`. Publish the bridge configuration and explicitly enable it after configuring named consumers. Preserve existing tables, migration history, keys, credentials, session ownership and callback configuration; do not reset the database.

## Stable consumer binding

A browser consumer's binding hash is derived from its issuer, `browser.client_id`, `application_id`, `app_origin` and session cookie name. The default cookie name comes from `SESSION_COOKIE` or, when unset, from `APP_NAME`; `app_origin` defaults to `APP_URL`. The first sign-in of every user pins a projection owner row, native links and sync state to that hash. Renaming `APP_NAME`, setting or changing `SESSION_COOKIE`, moving `APP_URL` or rotating the client ID therefore changes the binding, and each existing user's next sign-in fails with `identity_projection_owner_fenced` (409); `ProjectionOwnership::transfer()` deliberately refuses a handoff. Pin these values explicitly in production configuration and change them only through a coordinated migration. `nvl:auth-identity-bridge:doctor` reports `stale_consumer_binding` when stored owner rows or user links reference a binding no configured consumer has, and fails under `--strict`.

## Consumer selection behind trusted proxies

Consumer selection now runs in the global middleware stack immediately after Laravel's `TrustHosts`/`TrustProxies` instead of first. Behind a TLS-terminating proxy, configure `trustProxies(at: ...)` for that proxy so `X-Forwarded-Proto`/`X-Forwarded-Host` resolve the HTTPS consumer origin; forwarded headers from untrusted addresses are still ignored and an `http` request remains `unknown_consumer_route`.

## Symfony MIME security floor

Laravel 13 consumers must use `symfony/mime` 8.1.10 or newer for [CVE-2026-45070](https://symfony.com/blog/cve-2026-45070-email-header-injection-via-non-token-characters-in-mime-parameter-names). This bridge rejects older MIME versions. Update the bridge and that transitive package together with `composer update nvl/auth-identity-bridge symfony/mime --with-dependencies --minimal-changes`, review the lock diff, then run `composer audit --locked` and the consuming app's affected tests. Commit the host lock file in the host's own repository.

Internal persistence models now use explicit field allowlists. Call package services for mutations; host applications must not depend on mass-assigning arbitrary attributes into internal bridge models. Explicitly loaded test adapter fixtures remain available through their existing `require_once`; only optimized classmap scanning excludes their foreign namespace.

## Provider transport isolation

Requests to the Identity provider no longer inherit `Http::globalOptions()`, `Http::globalMiddleware()` or the global request/response middleware, matching the existing service-target transport. A host that relied on a global proxy, header or retry policy to reach the provider must supply it at the network level (for example the standard `HTTPS_PROXY` environment variable); retries of provider writes are intentionally not available. The isolated transport uses `Http::withoutGlobalConfiguration()` (Laravel 13.25+) and lease renewal uses `Lock::refresh()` (Laravel 13.16+); on older Laravel 13 releases these calls fail closed, so run the bridge on Laravel 13.30 or newer, the same floor as the rest of the suite. The internal `IdentityPlatform\Laravel\Support\IdentityPsrClient` class was removed; it had no callers.

## Delegated command digests and subject bounds

Delegated-action command digests now keep float zero fractions (`1.0` no longer hashes like `1`). A retry that spans the upgrade with the same idempotency key and a command containing an integral float is reported as `delegation_idempotency_conflict`; let such in-flight actions finish before deploying or retry them with a new key. `UserSynchronizer::sync()` now rejects subjects longer than 128 bytes with `userinfo_invalid`, the bound the OIDC exchange and synchronization tables already enforce.

## 7.3.0 notes

- **Doctor `application_id` UUID check**: `nvl:auth-identity-bridge:doctor` now emits an `application_id_not_uuid` warning (failing under `--strict`) when any consumer or service target configures a non-UUID `application_id`.
- **Published bridge config env toggles**: `config/nvl-auth-identity-bridge.php` now reads `NVL_AUTH_IDENTITY_BRIDGE_ENABLED` (default `false`) and `NVL_AUTH_IDENTITY_BRIDGE_MIGRATIONS_ENABLED` (default `true`). Existing published configs continue working; republish or add `env()` calls if you toggle per environment.
- **Single-choice contexts and Inertia logout**: Opt into skipping `/auth/contexts` when only one context is available with `routes.auto_select_single_context => true` (`IDENTITY_AUTO_SELECT_SINGLE_CONTEXT`), bind `Auth\ContextsViewRenderer` for custom Inertia/SPA context views, and use `Identity::browser()->logoutResponse($request)` in Inertia logout actions instead of `Auth::logout()`.

