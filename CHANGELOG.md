# Changelog

## [Unreleased]

## [8.0.1] - 2026-12-10

<!-- NVL GENERATED CHANGES START -->
### Changed

- replace multi-table bridge with lean zero-table Identity Platform SDK
- harden all 26 packages, sync v8 docs and Boost skills for production
<!-- NVL GENERATED CHANGES END -->

## [8.0.0] - 2026-12-09

### Breaking Changes

- Advance to NVL Light family 8.0.0 and remove multi-tenant `nvl/ownership` isolation, adoption adapters, and `HasOwnership` model coupling.

## [7.3.1] - 2026-12-09

### Fixed

- Apply a bounded 5-second NTP clock-skew tolerance in `AuthorizationClient` (`Contract::lifetime($data, 60, 5)` and `assurance.verified_at <= microtime(true) + 5`) and `Principal::recentMfa()`, matching `ResourceVerifier`, so small provider clock drift no longer fails `/auth/callback` with `401 invalid_authorization_response` while larger future drift still fails closed.
- Resolve `ConsumerGraph` lazily inside `handle()` in `BrowserSafety`, `RequireSession`, `RequireAuthority`, and `ApiCredential` (and bind them lazily in `IdentityServiceProvider`), and return `null` from the `IdentityRequestGuard` callback on `consumer_selection_required`, preventing post-response `Kernel::terminateMiddleware()` crashes (`503 consumer_selection_required` / headers already sent) after `SelectConsumer` exits its scope while direct `Identity::browser()` / `IdentityAccess::user()` calls continue to fail closed.

<!-- NVL GENERATED CHANGES START -->
### Changed

- tolerate 5s NTP clock skew and resolve middleware consumer graph lazily
<!-- NVL GENERATED CHANGES END -->

## [7.3.0] - 2026-12-09

### Added

- Add `ConsumerClient::readInvitation(string $id, ?Request $request = null): InvitationRecord` and `Consumer\InvitationRecord` (with `?string $acceptedSubjectId`) consuming `POST /api/consumer/v1/app/invitations/read` for O(1) invitation lookups.
- Add `BrowserLifecycle::logoutResponse(Request $request, bool $central = false, ?string $redirectTo = null)` and `BrowserLifecycle::navigationResponse()` returning HTTP `409` with `X-Inertia-Location` when `X-Inertia` is present, JSON `{redirect}` for JSON callers, and standard redirects otherwise; wire `BrowserController` logout/selection/auto-continue routes through the same helper.
- Add opt-in `routes.auto_select_single_context` (`IDENTITY_AUTO_SELECT_SINGLE_CONTEXT`, default `false`), `BrowserLifecycle::selectSingleContext()`, and the `Auth\ContextsViewRenderer` interface for custom Inertia/SPA `/auth/contexts` rendering.
- Emit structured, non-secret `oidc_token_invalid` warning logs (consumer, operation, and failure reason without tokens, secrets, or claim values) in `OidcClient`, and warn with `application_id_not_uuid` in `nvl:auth-identity-bridge:doctor` (failing under `--strict`) when any consumer or service target configures a non-UUID `application_id`.
- Document and test end-to-end 4-service M2M `ServiceTokenManager` / `ServiceTargetHttp` + `nvl/mail-notification-bridge` + `ApiCredential` wiring (`SERVICE-TARGETS.md`) and a coarse-role-to-Spatie sync listener recipe on `ContextSelected` / `AuthenticatedSessionEstablished` (`AUTHORIZATION.md`).

### Fixed

- Allow spaces in absolute filesystem paths for `http.ca_bundle` and `session.files` (for example macOS `Application Support` paths) while continuing to reject relative paths, traversal segments, schemes, and control characters.
- Accept `DateTimeInterface` values (such as Laravel Carbon instances) in `Users\Transforms\NullableTimestamp`, returning `DateTimeImmutable`.
- Read `NVL_AUTH_IDENTITY_BRIDGE_ENABLED` and `NVL_AUTH_IDENTITY_BRIDGE_MIGRATIONS_ENABLED` via `env()` in the published `nvl-auth-identity-bridge.php` config stub.
- Cache `NativeMappingDefinition::preflight()` once per import page/batch and replace per-row `createOrFirst()` nested savepoints with bounded chunk savepoints (`CHUNK_SIZE = 25`) plus `insertOrIgnore()` + row locking in `UserImportBootstrap`, `ProjectionOwnership`, and `UserSnapshotRepository`.

<!-- NVL GENERATED CHANGES START -->
### Changed

- add v7.3.0 DX fixes, O(1) invitation lookup, Inertia logout, M2M & role-sync recipes
<!-- NVL GENERATED CHANGES END -->

## [7.2.0] - 2026-12-07

### Fixed

- Run consumer selection right after Laravel's `TrustHosts`/`TrustProxies` global middleware instead of before it, so a consumer behind a trusted TLS-terminating proxy (`X-Forwarded-Proto: https`) is selected instead of failing every request with `unknown_consumer_route`. Forwarded headers from untrusted addresses are still ignored.
- Accept the encrypted `X-XSRF-TOKEN` header that axios and Inertia send for public browser commands (sign-in, sign-out, context and application-context selection), decrypted as Laravel's CSRF middleware does, instead of refusing it with `csrf_refused`.

### Changed

- A non-default `identity.connection` now fails with `identity_connection_must_be_default` instead of the generic `invalid_identity_configuration`; the identity connection must be the default database connection.
- `nvl:auth-identity-bridge:doctor` warns with `stale_consumer_binding` when stored projection owners or user links reference a binding no configured consumer has (for example after renaming `APP_NAME` or moving `APP_URL`), or `binding_check_unavailable` when identity storage cannot be read, and `--strict` now fails on warnings. A correctly configured install still passes `--strict`; JSON output only gains a `warnings` key when there is a warning.

<!-- NVL GENERATED CHANGES START -->
### Changed

- add non-consumer passthrough and same-app sibling session invalidation
- Waves 1-3 correctness, security, curl reuse, and skill fixes across 15 packages
<!-- NVL GENERATED CHANGES END -->

## [7.1.0] - 2026-11-17

### Fixed

- Hash delegated-action commands with `JSON_PRESERVE_ZERO_FRACTION`, so changing a value between integer `1` and float `1.0` under the same idempotency key is an idempotency conflict instead of replaying the original result.
- Reject a verified UserInfo subject longer than 128 bytes in `UserSynchronizer::sync()` before writing, matching the OIDC exchange bound and the synchronization storage instead of failing on PostgreSQL.

<!-- NVL GENERATED CHANGES START -->
### Changed

- consumer-audit fixes across the suite, UTC timestamps, core/forms release ordering
<!-- NVL GENERATED CHANGES END -->

## [7.0.4] - 2026-11-13

### Fixed

- Treat an OAuth `error=access_denied` callback whose `state` matches a live login transaction as the person going back (Identity's "Back to {app}"): consume the transaction, exchange nothing and return to the path the sign-in started from, instead of showing "Sign in again" with HTTP 401. A decline without a matching transaction, one carrying a `code` or another issuer, and every other `error` value still fail as before.

<!-- NVL GENERATED CHANGES START -->
### Changed

- return a declined sign-in to its start
<!-- NVL GENERATED CHANGES END -->

## [7.0.3] - 2026-11-13

### Fixed

- Re-check delegated-action idempotency under the session overlay `FOR UPDATE` lock and replay concurrent unique races cleanly, compare contract identities strictly in `SessionManager`, and preserve `Retry-After` and security headers on rate-limited and callback responses.

<!-- NVL GENERATED CHANGES START -->
### Changed

- harden package runtime safety, PostgreSQL portability and test performance
<!-- NVL GENERATED CHANGES END -->

## [7.0.2] - 2026-11-11

### Fixed

- Match retained consumer commands, their receipts, redeemed delegation versions and the selected application context regardless of JSON object key order, so reordered JSON object keys no longer turn replays into `idempotency_conflict`, lose commit recovery or clear a valid context.
- Send provider requests without the host's global HTTP client middleware and options, so an ambient retry cannot replay a single-use code, refresh or import request and ambient credentials, headers or URL rewrites cannot reach the provider.
- Stop a provider download as soon as it exceeds the configured response limit instead of only checking the size after buffering it.
- Refuse an ID token signed with any algorithm other than the configured one as `oidc_token_invalid` (401) rather than reporting a provider outage.
- Keep access, refresh, authorization-code, login-state and resource credentials out of exception stack-trace arguments.
- Make `IdentityLogin`, `IdentitySession` and `IdentityInbox` mass-prunable so the host's `model:prune` schedule removes abandoned sign-in transactions, sessions past their absolute deadline and receipts beyond every replay window; these rows previously accumulated forever.
- Keep delegated reporting capabilities and consumer operation input out of exception stack-trace arguments (`ConsumerClient::call()` and `::report()` now mark those parameters sensitive).
- Refuse a value of the wrong backing type in the `EnumValue` native transform as `native_transform_invalid` instead of raising a `TypeError`.
- Remove the unreferenced internal `Support\IdentityPsrClient`; the OIDC client already sends every library request through its own bounded transport.
- Require Laravel 13.30 or later. The package calls `Lock::refresh()` and `Http::withoutGlobalConfiguration()`, which earlier 13.x releases do not provide.

<!-- NVL GENERATED CHANGES START -->
### Changed

- bound provider responses and correct journal and sync edge cases
<!-- NVL GENERATED CHANGES END -->

## [7.0.1] - 2026-11-05

### Fixed

- Require patched Symfony HTTP Foundation 7.4.23+/8.1.11+ and reject affected HTTP Kernel and Routing releases in standalone installations, independently of Core's dependency protections.

<!-- NVL GENERATED CHANGES START -->
### Changed

- require patched Symfony components
- Merge remote-tracking branch 'origin/main'
<!-- NVL GENERATED CHANGES END -->

## [7.0.0] - 2026-11-03

- Add the existing Identity Platform Laravel consumer as the independently installable nvl/auth-identity-bridge package. Preserve its PHP API, migrations and security boundaries.
- Add opt-in Composer discovery and suite package/test integration.

- Recheck local session liveness before returning generic consumer responses, including after provider waits and option-cache hits. Preserve typed managed commit/recovery outcomes.
- Expand the portable integration skill with source routing and practical browser, data, recovery, synchronization and scoped-impersonation workflows.

- Clear bridge release conformance with strict executable PHP, explicit persistence allowlists on every affected model, and NVL attribution while retaining proprietary terms. Preserve migration names and schema operations.
- Exclude unpatched Symfony MIME below 8.1.10 and document the targeted consumer upgrade.
- Keep the explicitly required foreign-namespace test adapter out of optimized classmap scanning.

- Reject non-string configured model connections with the existing configuration error before handing them to Eloquent; preserve configured and per-model string connections.

- Qualify the complete bridge at PHPStan max with validated wire/configuration contracts and accurate Eloquent types; retain authorization and expiry fences. Reject malformed cached JWKS, refresh expiry claims and import subjects; preserve bound-session fluent calls and Laravel Gate event semantics.

- Declare the extensions and direct JOSE, URI, Carbon, PSR and HTTP foundation dependencies already used by the bridge, so isolated installs and dependency-boundary checks do not rely on incidental transitive requirements.

- Publish identity-config before authentication is enabled and complete portable API, installation and event references. Keep the standalone Laravel merge behavior, machine protocols and existing schema intact in suite diagnostics and qualification.
