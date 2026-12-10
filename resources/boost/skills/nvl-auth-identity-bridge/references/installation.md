# Install and publish: nvl/auth-identity-bridge

Targets PHP 8.4+ and Laravel 13. This standalone Identity Platform consumer retains the `IdentityPlatform\Laravel` PHP namespace and requires neither `nvl/core` nor `nvl/auth`.

```sh
composer require nvl/auth-identity-bridge:^8.0
```

## Provider discovery

Composer package discovery registers these package-owned providers:

- `IdentityPlatform\Laravel\Providers\AuthIdentityBridgeServiceProvider`

The discovered provider merges `config/identity.php` and keeps browser authentication inactive until `identity.enabled` is true. Mount routes explicitly via `IdentityRoutes::session()`, `IdentityRoutes::oidc()`, `IdentityRoutes::webhooks()`, and `IdentityRoutes::delegation()`.

Do not publish or copy vendor providers into the application. If discovery is deliberately disabled, register these exact classes in the application’s `bootstrap/providers.php`. Host policy and extension bindings belong in an application provider; see [usage](usage.md) for which bindings are required.

## Skills

Laravel Boost discovers this folder at `resources/boost/skills/` in the installed Composer package. In the consumer application, run:

```sh
php artisan boost:install --skills --no-interaction
```

Select skills through the installed Boost configuration when setting it up interactively. `php artisan boost:update --no-interaction` refreshes selected resources. Boost is a consumer development tool, not a required runtime dependency of this package. Agent Skills folders can also be copied to the skill directory supported by another agent; copy the entire folder so references and any scripts remain available.

The package also exposes its native Laravel publish group:

```sh
php artisan vendor:publish --tag=nvl-auth-identity-bridge-skills --no-interaction
```

That group copies the full skill tree to `.agents/skills`. Avoid force-overwriting application-authored changes; keep local conventions separate from vendor guidance.

## Publishable groups

- `identity-config`
- `nvl-auth-identity-bridge-config`
- `nvl-auth-identity-bridge-migrations`
- `nvl-auth-identity-bridge-skills`

## Configuration

```sh
php artisan vendor:publish --tag=nvl-auth-identity-bridge-config --no-interaction
```

The group publishes `config/identity.php` (master switch, provider origin, default OIDC client, per-host `consumers`, `local_logout_overrides`, `sync_fields`, permission manifest `sources`, M2M `resource`/`services`, webhook secrets, and `migrations.enabled`). Keep client and webhook secrets in environment variables; never store closures in cacheable configuration. Rebuild configuration caches and restart long-lived workers after reviewed changes.

## Migrations

Choose exactly one migration owner before the first migration:

- **Vendor-loaded:** enable the package migration loader and run ordinary `php artisan migrate --no-interaction` after reviewing storage and bindings.
- **Published:** publish the tagged files, disable `identity.migrations.enabled` before migrating, then review and edit the application-owned copies before their first execution.

```sh
php artisan vendor:publish --tag=nvl-auth-identity-bridge-migrations --no-interaction
```

Publish migrations once during initial setup. Laravel retimestamps published migrations; publishing again can create duplicate dated copies even without `--force`. Update config or skills with their separate tags, and avoid a blanket `--provider` publication after migration setup. Do not run both vendor and host migration copies. Keep applied history intact; evolve an installed schema with a new reviewed host migration. Preserve required keys, unique constraints, indexes, and transaction connection.

This bridge creates zero extra database tables: its single migration (`2026_12_09_000001_nvl_auth_identity_bridge_user_columns.php`) adds five nullable `identity_*` columns onto `config('identity.users_table', 'users')`. Vendor migration loading is controlled by `identity.migrations.enabled` (defaults to true); set it to false if you publish and manage the migration in your application. Add the `HasIdentity` trait and `array`/`datetime` casts to your `User` model.

## Artisan operations

These commands are registered by Composer-discovered package providers. Feature-gated commands require the corresponding enabled adapter/runtime. Read each installed command’s `--help` before supplying operation options:

- `php artisan nvl:auth-identity-bridge:doctor --help`
- `php artisan identity:import --help`
- `php artisan identity:sync-permissions --help`
- `php artisan identity:sync --help`

## Verify the consumer

Use the package-specific checks in [usage](usage.md), verify required host bindings and run the affected consumer tests. Publishing files is not application or production certification. Preserve the documented explicit actor, revision, owner, locale and outer-commit requirements when adapting HTTP, CLI or jobs.

Official framework guidance: [Laravel package development](https://laravel.com/docs/13.x/packages) and [Boost third-party package skills](https://laravel.com/docs/13.x/boost#third-party-package-skills).
