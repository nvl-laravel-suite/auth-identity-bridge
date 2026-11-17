# Upgrading

The initial suite package uses the 7.x family version. Replace the Composer requirement `identity-platform/laravel` with `nvl/auth-identity-bridge`. PHP imports remain `IdentityPlatform\Laravel`. Publish the bridge configuration and explicitly enable it after configuring named consumers. Preserve existing tables, migration history, keys, credentials, session ownership and callback configuration; do not reset the database.

## Symfony MIME security floor

Laravel 13 consumers must use `symfony/mime` 8.1.10 or newer for [CVE-2026-45070](https://symfony.com/blog/cve-2026-45070-email-header-injection-via-non-token-characters-in-mime-parameter-names). This bridge rejects older MIME versions. Update the bridge and that transitive package together with `composer update nvl/auth-identity-bridge symfony/mime --with-dependencies --minimal-changes`, review the lock diff, then run `composer audit --locked` and the consuming app's affected tests. Commit the host lock file in the host's own repository.

Internal persistence models now use explicit field allowlists. Call package services for mutations; host applications must not depend on mass-assigning arbitrary attributes into internal bridge models. Explicitly loaded test adapter fixtures remain available through their existing `require_once`; only optimized classmap scanning excludes their foreign namespace.

## Provider transport isolation

Requests to the Identity provider no longer inherit `Http::globalOptions()`, `Http::globalMiddleware()` or the global request/response middleware, matching the existing service-target transport. A host that relied on a global proxy, header or retry policy to reach the provider must supply it at the network level (for example the standard `HTTPS_PROXY` environment variable); retries of provider writes are intentionally not available. The isolated transport uses `Http::withoutGlobalConfiguration()` (Laravel 13.25+) and lease renewal uses `Lock::refresh()` (Laravel 13.16+); on older Laravel 13 releases these calls fail closed, so run the bridge on Laravel 13.30 or newer, the same floor as the rest of the suite. The internal `IdentityPlatform\Laravel\Support\IdentityPsrClient` class was removed; it had no callers.

## Delegated command digests and subject bounds

Delegated-action command digests now keep float zero fractions (`1.0` no longer hashes like `1`). A retry that spans the upgrade with the same idempotency key and a command containing an integral float is reported as `delegation_idempotency_conflict`; let such in-flight actions finish before deploying or retry them with a new key. `UserSynchronizer::sync()` now rejects subjects longer than 128 bytes with `userinfo_invalid`, the bound the OIDC exchange and synchronization tables already enforce.

